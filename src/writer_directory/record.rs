//! Recording a new storage location in the registry, so that a later process
//! start can find the same six objects again without being told their IDs, and
//! retiring that record, so that no later start uses the location.
//!
//! Test-only like its parent, and nothing calls it outside tests. The record is
//! the one value of one protected key that the service can only read. That the
//! key exists marks an attempt at setup, and it stays empty until everything else
//! has succeeded. The registry and the disk are not changed together, and nothing
//! here retries, resumes or repairs what an attempt left behind, or removes it to
//! start over.
//!
//! A new record names no file. `create_inventory_file` can create the one inventory
//! file, empty, and returns its ID without recording it, as the service may only
//! read the key. `create_and_send_inventory_file` sends that ID to the installer.
//! `bind_file` can then add, once, the name and ID of that file, so that a later
//! process need not be told that ID or learn it from whatever file is there by then.
//! It stays in the same value, so the file and its location are always read, compared
//! and retired together. `check_active_file` can later tell an administrator whether an
//! active record names the one file that the data folder shows now. That permits nothing,
//! and does not show that setup finished or that no reset was started.
//!
//! A retired record differs only in its first bytes, so it still says which
//! objects it was about. It is written only while the location's lock is held and,
//! outside that, the observation guard and the monitor lock.
//! Every use of a record but a monitor's reads it again under that lock and stops if it
//! changed, so one read just before it was retired is not used either. Retiring it is not
//! a reset: nothing in the location is changed or removed. `check_retired_file`
//! can then look at what the data folder shows, but that permits nothing either.
//! `remove_retired_file` checks all of it again and removes that one file. Nothing
//! else is ever removed, and the record stays as it is, retired and naming the file.
//! If that was interrupted or failed, `observe_retired_file` can tell someone who looks
//! into it whether the folder now shows that file or nothing, but not why.
//!
//! A record also names the monitor lock, which `with_recorded_monitor` takes for a
//! monitor. In this module, the location's lock always means the owner lock, which a
//! monitor does not take, so that a writer can use the location meanwhile. A monitor
//! therefore reads the record again only under its own lock. The guard that
//! `acquire_observation_guard` returns is separate from both locks. A monitor should take
//! that guard and its lock with `with_guarded_monitor`, which keeps both for its whole run.
//!
//! Only `mark_for_reset` with `Begin` takes all three, so that it does not retire the
//! record while a monitor that takes them observes or may still clear its startup
//! warning. Nothing else that changes something here keeps a monitor out: it takes only
//! the owner lock, or none while it sets up. Whoever sets up, binds or resets, also with
//! `Begin`, must still see to it that no monitor runs or starts.
//!
//! A record is trusted for where it is and for its key's owner and rules. It does
//! not show who made it, that it is recent, or that an ID was not reused. It is
//! no permission to write or to enable the service. Another process can see it
//! once it is written, but nothing is promised after a power loss. That includes
//! a retired record that was never confirmed: the active one may then be back. So
//! a usable record alone must never decide that the service can be enabled.

use super::{
    DATA, ExpectedLocation, HeldDirectory, NT, ONE_PART, ObservationGuard, ROLE_BYTES, ROLE_UNITS,
    RetiredContents, SIX_PARTS, TWO_PARTS, contents, each_once, hold_observation,
    matches_data_file,
    setup::{self, NewLocation},
    with_locked_location, with_monitor_lock,
};
use crate::{
    inspect,
    native::{self, Exposure, Identity},
    owner_lock::{ExpectedLock, MonitorLock, Refusal},
    writer_token,
};
use std::os::windows::io::{AsHandle, BorrowedHandle};
use windows::{
    Win32::{
        Foundation::{ERROR_SUCCESS, WIN32_ERROR},
        Security::{
            DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::READ_CONTROL,
        System::Registry::{
            HKEY, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_BINARY,
            REG_CREATE_KEY_DISPOSITION, REG_CREATED_NEW_KEY, REG_OPTION_NON_VOLATILE,
            REG_OPTION_OPEN_LINK, REG_SAM_FLAGS, REG_VALUE_TYPE, RegCreateKeyExW, RegFlushKey,
            RegGetKeySecurity, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        },
    },
    core::{Owned, PCWSTR, w},
};

/// The key in the caller's parent key, and its only value.
const KEY: PCWSTR = w!("Binding");
const VALUE: PCWSTR = w!("Record");

/// Whether a record's location may be used. All else in the record is the same,
/// including its version and any file.
#[derive(Clone, Copy, Debug)]
enum State {
    Active,
    Retired,
}

impl State {
    /// What a record starts with, before its version.
    fn magic(self) -> [u8; 3] {
        match self {
            State::Active => *b"SWR",
            State::Retired => *b"SWX",
        }
    }
}

/// A record's version: without and with a file. Versions 1 and 2 were the same without
/// the monitor lock. They are refused, never converted.
const UNBOUND: u8 = 3;
const BOUND: u8 = 4;

/// The one inventory file, by its name in the data folder and its file ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BoundFile<'a> {
    leaf: &'a str,
    id: u64,
}

/// What a record says besides its state, service and name.
#[derive(Clone, Copy, Debug)]
struct Recorded<'a> {
    expected: ExpectedLocation,
    data_id: u64,
    monitor_id: u64,
    file: Option<BoundFile<'a>>,
}

/// A registry value as it was read: its type and its bytes.
type Value = (REG_VALUE_TYPE, Vec<u8>);

/// What to do with the held data folder, once.
type Use<'a, R> = Box<dyn FnOnce(&HeldDirectory<'_>) -> Option<R> + 'a>;

/// What is left to do to retire a record once the monitor lock is held, once.
type Rest<'a> = Box<dyn FnOnce() -> Result<Option<()>, Refusal> + 'a>;

/// Where the volume, the file IDs and the name start. The service comes first.
const VOLUME_AT: usize = 24;
const IDS_AT: usize = 28;
const NAME_AT: usize = 76;
/// Bytes in the longest record: two names, and with the second its file's ID and
/// two zeros. A UTF-16 unit takes at most three in UTF-8.
const MAX_BYTES: usize = NAME_AT + 2 * 3 * inspect::MAX_NAME_UNITS + size_of::<u64>() + 2;

/// Tries once to create the storage location `name` in `root` for `service`, as
/// `create_location` does and with the same demands, and to record it in a new
/// key in `parent`. The key is created first and must not exist, even empty.
///
/// The caller must be a trusted, elevated installer that knows this to be the
/// first installation, which a missing key does not show. It must be the only one
/// running, with the service stopped and no monitor running or starting meanwhile.
/// `parent` must be an open key meant for this alone, not volatile, in the 64-bit view
/// of the local machine's registry. The caller must have checked that it and the keys
/// above it are protected, and not links, virtualized or mapped elsewhere: Windows would
/// follow a link here. None of that is checked.
///
/// `None` gives no reason. It can leave the key behind, empty or even with a
/// usable record, and the location in part or complete. The same is true if the
/// process ends before this returns. The service must then stay disabled until
/// someone has looked into it, even if `with_recorded_location` would succeed. It
/// must never lead to trying again or to deleting or adopting what is there. The
/// calls to Windows can block.
#[must_use = "the service must stay disabled unless this succeeded"]
pub fn install_location(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
) -> Option<()> {
    install_in_order(
        name,
        service,
        || reserve(parent, service),
        || setup::create_location(root, name, service),
        write,
    )
}

/// Runs the three steps of `install_location` in order, stopping at the first
/// that fails. Nothing is reserved for an invalid name, and nothing is written
/// unless what was created makes a valid record.
fn install_in_order<K>(
    name: &str,
    service: &[u32; 5],
    reserve: impl FnOnce() -> Option<K>,
    create: impl FnOnce() -> Option<NewLocation>,
    write: impl FnOnce(&K, &[u8]) -> Option<()>,
) -> Option<()> {
    if !inspect::valid_name(name) {
        return None;
    }
    let key = reserve()?;
    let NewLocation {
        expected,
        data_id,
        monitor_id,
    } = create()?;
    let recorded = Recorded {
        expected,
        data_id,
        monitor_id,
        file: None,
    };
    write(&key, &encode(State::Active, name, service, recorded)?)
}

/// Tries once to hold the storage location `name` in `root` that was recorded in
/// `parent` for `service`, and its data folder, then calls `use_it` with that
/// folder and returns its result. Everything is released before this returns.
///
/// The key and the record are checked again once all is held, and must not have
/// changed. A record that `mark_for_reset` retired is refused, even if that
/// happened after it was first read. This holds only if nobody changes the record
/// without holding the lock.
///
/// `name` and `service` must come from a trusted source other than the record,
/// which must agree with both. `parent` must be the key that `install_location`
/// was given, or one opened again with the same demands, which are not checked
/// here either. `root` must be as `with_locked_location` requires, and what that
/// says about its limits and about `use_it` applies here too.
///
/// `Busy` comes only from opening the lock file. `Unavailable` is anything else,
/// including a missing, unreadable, unexpected, changed or retired key or record.
/// Neither may lead to repairing anything or using another location. Success does
/// not show that setup finished or that no reset was started. Nor does it show that
/// a file was bound or is there: a record with a file and one without are treated
/// the same, and no file is looked for, unlike in `check_active_file`. The calls to
/// Windows can block.
pub fn with_recorded_location<R>(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    use_it: impl FnOnce(&HeldDirectory<'_>) -> R,
) -> Result<R, Refusal> {
    use_in_order(
        name,
        service,
        |access| read(parent, access, service),
        |expected, data_id, used| hold(root, name, service, expected, data_id, used),
        use_it,
    )
}

/// Runs the steps of `with_recorded_location` in order, stopping at the first
/// that fails. Only an active record is used, and the key is only ever read.
fn use_in_order<K, R>(
    name: &str,
    service: &[u32; 5],
    read: impl Fn(REG_SAM_FLAGS) -> Option<(K, Value)>,
    hold: impl FnOnce(ExpectedLocation, u64, Use<'_, R>) -> Result<Option<R>, Refusal>,
    use_it: impl FnOnce(&HeldDirectory<'_>) -> R,
) -> Result<R, Refusal> {
    recheck_in_order(
        State::Active,
        REG_SAM_FLAGS(0),
        name,
        service,
        read,
        |found, used| hold(found.expected, found.data_id, used),
        |_| {
            Some(|key, data: &HeldDirectory<'_>| {
                drop(key);
                Some(use_it(data))
            })
        },
    )
}

/// Tries once to take the monitor lock of the storage location `name` in `root` that was
/// recorded in `parent` for `service`, then calls `use_it` with that lock and returns its
/// result. Everything is released before this returns. Only an active record is used, with
/// a file or without. It is only read, as is the location.
///
/// The key and the record are read again once the lock is held, and must not have changed.
/// That shows only that both reads were equal. It does not keep the record from changing
/// right after, or show that it did not change and change back in between. `mark_for_reset`
/// with `Begin` takes the monitor lock too, so it does not retire the record while `use_it`
/// runs. Nothing else is kept out: `bind_file` takes only the location's lock, which this
/// call does not, and setup takes neither while it makes the location and its record. So
/// the caller must see to it that none of these, a reset included, and no replacement or
/// restoring of the location, the key or its record, overlaps with this call. They demand
/// the same of their callers.
///
/// The caller must be the trusted, elevated monitor, which it must have checked itself.
/// `parent`, `root`, `name` and `service` must be as `with_recorded_location` requires,
/// with `root`, `parent` and all above them trusted and kept in place throughout. The
/// caller must also know independently that they belong to this very installation and to
/// the history whose flag `StartupMark` uses. None of that is checked. What
/// `MonitorLock::acquire` demands applies here too. `use_it` must be trusted and
/// contain the whole run, as the lock is released once it returns. It runs at most once,
/// on this thread, with no key of this function left open.
///
/// A writer that uses `with_recorded_location` neither needs nor checks the monitor lock,
/// so it can work meanwhile, and also if that lock's file is missing or replaced.
///
/// `Busy` comes only from a sharing violation on the monitor lock's file. The record is
/// then not read again. `Unavailable` is anything else, including a missing, unreadable,
/// unexpected, changed or retired key or record, one written before records named this
/// lock, and a file at the lock's name that is not the recorded one, even if it has the
/// right owner and rules. After either, `use_it` was not called. The caller must leave
/// the flag alone, not try again in this run, and handle the refusal outside this call as
/// `StartupMark::refused` describes. Neither refusal permits monitoring or rules out
/// maintenance or a retired record, so the caller must check for those separately. Neither
/// may lead to repairing, replacing or adopting anything.
///
/// Success alone is no reason to start monitoring. It does not show that setup finished,
/// that no reset was started, that an ID was not reused, or what is left after a power
/// loss. The calls to Windows can block.
pub fn with_recorded_monitor<R>(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    use_it: impl FnOnce(&mut MonitorLock<'_>) -> R,
) -> Result<R, Refusal> {
    monitor_in_order(
        name,
        service,
        |access| read(parent, access, service),
        |expected, monitor_id, unchanged| {
            with_monitor_lock(root, name, expected, monitor_id, service, |lock| {
                unchanged().then(|| use_it(lock))
            })
        },
    )
}

/// Tries once to take the observation guard of the storage location `name` in `root` that
/// was recorded in `parent` for `service`, and returns it. Only an active record is used,
/// with a file or without. It is only read, as is the location. Neither lock is needed or
/// looked at, so other processes may hold both.
///
/// The key and the record are read again once the folder is held, and must not have
/// changed, which shows no more than it does for `with_recorded_monitor`. No key of this
/// function is left open. While the guard is held, `mark_for_reset` with `Begin` is refused
/// and so does not retire the record. Nothing else keeps the record from changing.
///
/// The caller must be the trusted, elevated monitor. `parent`, `root`, `name` and `service`
/// must be as `with_recorded_monitor` requires, known independently to belong to this very
/// installation. No setup, binding, reset or other maintenance, and no replacement of the
/// location, its folders, the key or its record, may overlap with this call or the guard.
/// None of that is checked.
///
/// The guard must be taken before any trace is created or attached to and before trying
/// the monitor lock. If that lock is refused while the guard is held, what
/// `StartupMark::refused` describes still applies. The guard must be held until the whole
/// run is over, including the wait for a writer's last reply and any clearing of the startup
/// flag. It must not be released earlier and taken again for that. `with_guarded_monitor`
/// does all this and says why.
///
/// Every refusal is `Unavailable`, never `Busy`. It gives no reason and does not show that
/// another monitor runs: any conflicting handle, such as that of an attempt to begin a
/// reset, or a damaged folder or record, has the same effect. The caller must then not
/// observe, leave the startup flag alone, not try again in this run and give no advice to
/// clean up. It must never lead to repairing, replacing or adopting anything.
///
/// Success alone is no reason to monitor, start a writer or change a trace. What
/// `ObservationGuard` says about its limits applies, above all that another installation
/// or a moved location may have a separate guard. The calls to Windows can block.
pub fn acquire_observation_guard<'r>(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'r>,
    name: &str,
    service: &[u32; 5],
) -> Result<ObservationGuard<'r>, Refusal> {
    monitor_in_order(
        name,
        service,
        |access| read(parent, access, service),
        |expected, _, unchanged| {
            let guard = hold_observation(root, name, expected, service)?;
            Ok(unchanged().then_some(guard))
        },
    )
}

/// Tries once to take the observation guard, as `acquire_observation_guard` does, and then
/// the monitor lock, as `with_recorded_monitor` does. With the guard, it calls `run` exactly
/// once, whether or not it got the lock, and returns its result. The lock is released before
/// the guard, and both before this returns, also if `run` panics.
///
/// The guard is kept until the end because a later monitor could otherwise observe while
/// this one still waits for its writer. That one would be refused the lock and might end
/// before its own writer began. If this one then cleared the flag, nothing would tell of
/// that gap. A monitor that does not ask for the guard can still cause this.
///
/// The caller must meet all that both functions demand, for as long as this runs. That it
/// got the guard, or the lock too, permits nothing by itself.
///
/// `Err` always means that the guard was refused, and is always `Unavailable`. The lock was
/// then not tried and `run` not called. The caller must report "Monitoring is unavailable."
/// and end this run, with all that `acquire_observation_guard` says about a refusal. Saves
/// may be missed until a new run is started, which nothing here does.
///
/// `run` is lent the guard, which it can lend on to `Attempt::run`, and gets either the lock
/// or why that was refused. After such a refusal it must not touch the flag, and may observe
/// only as `StartupMark::refused` describes, if that is permitted independently, with a
/// warning throughout. `Unavailable` need not mean that another monitor has the lock: the
/// record may have changed since the guard was taken.
///
/// `run` must be trusted and contain the whole run: arming the flag, observing, closing the
/// trace's consumer, waiting until processing has returned, the one limited wait for the
/// writer in `Link::end_before_exit`, clearing the flag at most once and removing any
/// warning. It must not observe again after that. Nothing that it leaves behind, such as
/// a helper still waiting after a timeout, may use the flag. The process must then exit soon
/// and try nothing again. A service may report that it has stopped only once this has
/// returned. Only the wait for the writer is limited. Calls to Windows can block, and all
/// stays held meanwhile.
///
/// `run` may clear the flag only if it has the lock and `Link::end_before_exit` returned
/// `true` for this run's attempt. A `HANDLED`, which `StartupMark::clear_after_begin` accepts
/// too, is not enough here. `run` may claim `covered` only if it knows all of this:
///
/// - The startup listing succeeded.
/// - The trace was stopped cleanly and on request, its consumer is closed and processing has
///   returned.
/// - The final loss counts were read and are all zero, and there was no notice of a loss.
/// - No observation was left out, not even one discarded while stopping.
/// - The run did not reconnect to a trace that an earlier one left.
///
/// `Handoff::covered` alone does not demand all that. In any doubt the flag must stay set, so
/// that the next run warns. Even all of this does not show that Windows delivered every
/// event. None of it is checked.
pub fn with_guarded_monitor<R>(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    run: impl FnOnce(&ObservationGuard<'_>, Result<&mut MonitorLock<'_>, Refusal>) -> R,
) -> Result<R, Refusal> {
    guarded_in_order(
        run,
        || acquire_observation_guard(parent, root, name, service),
        |guard, run| {
            with_recorded_monitor(parent, root, name, service, |lock| {
                let run = run.take().expect("nothing took it before");
                run(guard, Ok(lock))
            })
        },
        |guard, run, refusal| run(guard, Err(refusal)),
    )
}

/// Runs the steps of `with_guarded_monitor` in order. `monitor` must take `run` and call it
/// while it holds the monitor lock, or leave it there and return why it has no lock. Then
/// `refused` gets it instead. The guard is released last.
fn guarded_in_order<G, F, R>(
    run: F,
    observe: impl FnOnce() -> Result<G, Refusal>,
    monitor: impl FnOnce(&G, &mut Option<F>) -> Result<R, Refusal>,
    refused: impl FnOnce(&G, F, Refusal) -> R,
) -> Result<R, Refusal> {
    let guard = observe()?;
    let mut run = Some(run);
    let ran = monitor(&guard, &mut run);
    match (ran, run) {
        (Err(refusal), Some(run)) => Ok(refused(&guard, run, refusal)),
        (ran, _) => ran,
    }
}

/// Runs the steps of `with_recorded_monitor` or `acquire_observation_guard` in order,
/// stopping at the first that fails. Unlike in `recheck_in_order`, `hold` takes the monitor
/// lock, whose file ID it is given, or the observation guard, which ignores that ID, and
/// nothing of the data. With that held, it must call the check it is given, which reads the
/// record again, and use or return what it holds only if that returns `true`. Otherwise it
/// releases it and returns `None`. Each key is closed again before the next step, and only
/// ever opened to read.
fn monitor_in_order<K, R>(
    name: &str,
    service: &[u32; 5],
    read: impl Fn(REG_SAM_FLAGS) -> Option<(K, Value)>,
    hold: impl FnOnce(ExpectedLocation, u64, &dyn Fn() -> bool) -> Result<Option<R>, Refusal>,
) -> Result<R, Refusal> {
    let read = || read(REG_SAM_FLAGS(0)).map(|(_, value)| value);
    let found = read().ok_or(Refusal::Unavailable)?;
    let (kind, record) = &found;
    let recorded =
        decode(State::Active, *kind, record, name, service).ok_or(Refusal::Unavailable)?;
    let unchanged = || read().as_ref() == Some(&found);
    hold(recorded.expected, recorded.monitor_id, &unchanged)?.ok_or(Refusal::Unavailable)
}

/// Tries once to create the empty inventory file `leaf` in the data folder of the
/// storage location `name` in `root`, whose active record names no file yet, and
/// returns its file ID, read from the very handle that created it. The file must be
/// new, on the location's volume, and pass `matches_data_file`. The location's lock
/// and data folder are held until it is closed again, and released before this
/// returns. The key is only read, and neither SQLite nor a listing is used.
///
/// The caller must be the trusted one-time setup code of the service itself, not the
/// normal monitor. Its process must already have the profile that
/// `writer_token::matches` requires, which is checked before anything is read. It
/// must know that this location was only just installed, protected and empty, and
/// that nobody else writes to it or uses its data, and must not impersonate or change
/// its identity meanwhile. Neither a record without a file nor a missing file shows
/// that. `parent`, `root`, `name` and `service` must be as `with_recorded_location`
/// requires. `leaf` must be the one name that this installation fixes for its
/// database, from a trusted source, never one that a user chose. Of all that, only
/// the profile, the record and that `leaf` is a single valid name are checked.
///
/// The ID means something only together with this volume, folder, `leaf` and
/// installation, and must not be logged. It is meant for the trusted installer, which
/// `create_and_send_inventory_file` sends it to. The installer must then keep the
/// service stopped and give the ID to `bind_file` while the file is still empty and
/// closed, before SQLite ever uses it.
///
/// `Busy` comes only from opening the lock file, with nothing created. `Unavailable`
/// is anything else, and can leave an empty file behind. The same is true if the
/// process ends before this returns. This is meant to be called only once, which is
/// not enforced: while the record is active and names no file, a second call is
/// refused only if something has that name. After a failure, or if the ID was lost, it
/// must not be tried again. The ID must never be looked up from the file that is
/// there, nor that file removed or replaced. The service must stay disabled until
/// someone has looked into it.
///
/// Success is no permission to open the file, with SQLite or otherwise, to enable
/// the service, or to repair or remove anything. It does not show that the folder
/// holds nothing else, such as files that SQLite would recover from, that the file
/// has no other stream or stays the same, that its ID will not be reused, or what is
/// left after a power loss. The calls to Windows can block.
#[must_use = "the ID must never be looked up later, and a failure may leave a file"]
pub fn create_inventory_file(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    leaf: &str,
) -> Result<u64, Refusal> {
    create_in_order(
        name,
        service,
        leaf,
        || writer_token::matches(service),
        |access| read(parent, access, service),
        |expected, data_id, used| hold(root, name, service, expected, data_id, used),
        |data| {
            let file = setup::create_file(data.folder.as_handle(), leaf).ok()?;
            let found = native::identity(file.as_handle()).ok()?;
            Some((file, found))
        },
        |file| matches_data_file(file.as_handle(), service),
    )
}

/// Runs the steps of `create_inventory_file` in order, stopping at the first that
/// fails. Nothing is read for an invalid `leaf` or without the right profile, and
/// nothing is held for a record that already has a file. `create` returns the new
/// file and what its handle says it is. The file is dropped while all is still held.
#[expect(clippy::too_many_arguments, reason = "each step is given separately")]
fn create_in_order<K, F>(
    name: &str,
    service: &[u32; 5],
    leaf: &str,
    qualified: impl FnOnce() -> bool,
    read: impl Fn(REG_SAM_FLAGS) -> Option<(K, Value)>,
    hold: impl FnOnce(ExpectedLocation, u64, Use<'_, u64>) -> Result<Option<u64>, Refusal>,
    create: impl FnOnce(&HeldDirectory<'_>) -> Option<(F, Identity)>,
    check: impl FnOnce(&F) -> bool,
) -> Result<u64, Refusal> {
    if !inspect::valid_name(leaf) || !qualified() {
        return Err(Refusal::Unavailable);
    }
    recheck_in_order(
        State::Active,
        REG_SAM_FLAGS(0),
        name,
        service,
        read,
        |found, used| hold(found.expected, found.data_id, used),
        |found| {
            if found.file.is_some() {
                return None;
            }
            Some(move |key, data: &HeldDirectory<'_>| {
                drop(key);
                // Covers creating and checking the file, and ends after it is closed.
                let _exposed = Exposure::new()?;
                let (file, Identity { volume, id, .. }) = create(data)?;
                if volume != found.expected.lock.volume || !check(&file) {
                    return None;
                }
                // Only an ID that could be recorded with this location is usable.
                let bound = Recorded {
                    file: Some(BoundFile { leaf, id }),
                    ..found
                };
                encode(State::Active, name, service, bound).map(|_| id)
            })
        },
    )
}

/// Tries once to add the inventory file to the active record of the storage
/// location `name` in `root`, and to have Windows write that to the disk. The file
/// is `leaf` in the data folder, with file ID `id` on the location's volume, and
/// must pass all that `check_retired_file` checks. The location's lock and data
/// folder are held meanwhile and released before this returns. The file is closed
/// again before the record is written. Neither it nor the location is changed.
///
/// The caller must be the trusted, elevated installer, finishing this very first
/// installation, with the service stopped and kept disabled, the database closed
/// and no other privileged process writing here. No monitor may be running or start
/// meanwhile: the location's lock does not keep one out, and `with_recorded_monitor`
/// relies on the record staying as it is. `parent`, `root`, `name` and `service` must be
/// as `with_recorded_location` requires. `leaf` must be the one name that this
/// installation fixes for its database.
///
/// `id` must be what `create_inventory_file` returned when the service newly created
/// that file in this folder, and have reached the caller in a way it trusts, as
/// through `FileIdReceiver` under all that its `receive` demands. It must never be
/// looked up from the folder or the file that is there now, as any replacement would
/// then be accepted. None of that is checked.
///
/// Only a record without a file is accepted. Another is refused unchanged, even if
/// it already names this very file, so a file is never replaced or bound again.
///
/// `Busy` comes only from opening the lock file, with nothing changed.
/// `Unavailable` is anything else, and does not show that the record is unchanged:
/// it may name the file without that being on the disk. The same is true if the
/// process ends before this returns. Unlike a reset, this has no step to confirm it
/// later, and it must not be tried again, even if the record then names no file.
/// The service must stay disabled until someone has looked into it. `check_active_file`
/// can confirm to them that the record names the file now, but not that this is on the
/// disk. If it refuses, the record may name the file all the same. Neither result
/// permits going on with this setup.
///
/// Success is no permission to enable the service, and does not prove what is left
/// after a power loss, that the file is a valid database, or who made it. Anyone
/// who relies on the file later must check it again. The calls to Windows can
/// block, and flushing can hold up others that write to the same part of the
/// registry.
#[must_use = "on failure the record may or may not name the file"]
pub fn bind_file(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    leaf: &str,
    id: u64,
) -> Result<(), Refusal> {
    let file = BoundFile { leaf, id };
    bind_in_order(
        name,
        service,
        file,
        |access| read(parent, access, service),
        |expected, data_id, used| hold(root, name, service, expected, data_id, used),
        |data| holds_only(data, file, service),
        write,
        flush,
    )
}

/// Runs the steps of `bind_file` in order, stopping at the first that fails.
/// Nothing is read for a name or ID that no file can have, and nothing is held for
/// a record that already has a file or whose IDs include this one.
#[expect(clippy::too_many_arguments, reason = "each step is given separately")]
fn bind_in_order<K>(
    name: &str,
    service: &[u32; 5],
    file: BoundFile<'_>,
    read: impl Fn(REG_SAM_FLAGS) -> Option<(K, Value)>,
    hold: impl FnOnce(ExpectedLocation, u64, Use<'_, ()>) -> Result<Option<()>, Refusal>,
    check: impl FnOnce(&HeldDirectory<'_>) -> bool,
    write: impl FnOnce(&K, &[u8]) -> Option<()>,
    flush: impl FnOnce(&K) -> Option<()>,
) -> Result<(), Refusal> {
    if !inspect::valid_name(file.leaf) || [0, u64::MAX].contains(&file.id) {
        return Err(Refusal::Unavailable);
    }
    recheck_in_order(
        State::Active,
        KEY_SET_VALUE,
        name,
        service,
        read,
        |found, used| hold(found.expected, found.data_id, used),
        |found| {
            if found.file.is_some() {
                return None;
            }
            let bound = Recorded {
                file: Some(file),
                ..found
            };
            let record = encode(State::Active, name, service, bound)?;
            Some(move |key, data: &HeldDirectory<'_>| {
                if !check(data) {
                    return None;
                }
                write(&key, &record)?;
                flush(&key)
            })
        },
    )
}

/// Whether the held data folder shows nothing but `file`, closed and set up for
/// `service`, within the limits of `contents::only_file`.
fn holds_only(data: &HeldDirectory<'_>, file: BoundFile<'_>, service: &[u32; 5]) -> bool {
    contents::only_file(data.folder.as_handle(), file.leaf, file.id, |file| {
        matches_data_file(file, service)
    })
}

/// Which step of an explicit reset `mark_for_reset` takes.
#[derive(Clone, Copy, Debug)]
pub enum Reset {
    /// Retires an active record, with the observation guard and the monitor lock held too.
    Begin,
    /// Only asks Windows again to put an already retired record on the disk. Neither the
    /// guard nor the monitor lock is needed or looked at.
    Confirm,
}

/// Tries once to retire the record of the storage location `name` in `root`, or
/// to confirm that it is retired, and to have Windows write that to the disk. The
/// location's lock and data folder are held meanwhile and released before this
/// returns. The record keeps its volume, IDs and any file, and
/// `with_recorded_location` refuses it while it is retired. Nothing in the location
/// is changed or removed, and no file is looked for.
///
/// `Begin` first takes the observation guard, then the monitor lock and only then the
/// location's lock, all as the same record names them. It keeps all three until the record
/// is flushed or something failed, and releases them in reverse. So it does not begin while
/// a monitor that takes them observes or may still clear its startup warning. It takes the
/// monitor lock only to keep others out, and never reads or changes the flag of
/// `StartupMark`. `Confirm` takes only the location's lock.
///
/// The caller must be a trusted, elevated maintenance process that was explicitly
/// told to reset this very installation, with the service stopped and kept
/// disabled and the database closed. No monitor may be running or start meanwhile, and no
/// other maintenance. What `Begin` holds is only one more defense against that. It does
/// not keep out older versions, the console, those that use a location somewhere else, a
/// restored record or location, or a privileged process that interferes. Windows may let
/// the service itself flush the key, so that `Confirm` succeeds does not show who asked.
/// `parent`, `root`, `name` and `service` must be as `with_recorded_location` requires.
/// None of that is checked.
///
/// `Begin` accepts only an active record and `Confirm` only a retired one. One
/// must never be turned into the other without someone having looked into it.
///
/// `Busy` comes only from a sharing violation on a lock's file, with nothing changed by
/// this call: that of either lock for `Begin`, and only of the location's for `Confirm`.
/// It does not show who has the file open. `Unavailable` is anything else, and does not
/// show that the record is unchanged: it may be retired without that being on the disk.
/// The same is true if the process ends before this returns. After a power loss, the
/// record may then be active again. So the service must stay disabled whatever the record
/// says. For `Begin`, `Unavailable` includes any refusal of the guard, also because a
/// monitor observes, and a missing or damaged monitor lock, which is never passed over.
///
/// Even a `Begin` that fails can cause a monitor that is just starting to be refused, and
/// that one must not try again in its run.
///
/// Success is no permission to delete anything, to enable the service or to start a
/// monitor or writer, as all is released by then. Whoever later removes the data must
/// first check and flush the record again under the location's lock, kept until it is
/// done, as `remove_retired_file` does for the inventory file. Nor does success prove what
/// is left after a power loss. The calls to Windows can block, so there is no limit on how
/// long all is held, and flushing can hold up others that write to the same part of the
/// registry.
#[must_use = "on failure the record may or may not be retired"]
pub fn mark_for_reset(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    reset: Reset,
) -> Result<(), Refusal> {
    mark_in_order(
        reset,
        name,
        service,
        |access| read(parent, access, service),
        |expected| hold_observation(root, name, expected, service),
        |expected, monitor_id, rest| {
            with_monitor_lock(root, name, expected, monitor_id, service, |_| rest())?
        },
        |expected, data_id, used| hold(root, name, service, expected, data_id, used),
        write,
        flush,
    )
}

/// Runs the steps of `mark_for_reset` in order, stopping at the first that fails.
/// Only `Begin` asks to write, and only when the key is opened again.
///
/// Only `Begin` calls `observe`, whose guard is kept until all else is released, and then
/// `monitor`. That must call what it is given while it holds the monitor lock, whose file
/// ID it is given too, and return the result. `hold` is called in there.
#[expect(clippy::too_many_arguments, reason = "each step is given separately")]
fn mark_in_order<K, G>(
    reset: Reset,
    name: &str,
    service: &[u32; 5],
    read: impl Fn(REG_SAM_FLAGS) -> Option<(K, Value)>,
    observe: impl FnOnce(ExpectedLocation) -> Result<G, Refusal>,
    monitor: impl FnOnce(ExpectedLocation, u64, Rest<'_>) -> Result<Option<()>, Refusal>,
    hold: impl FnOnce(ExpectedLocation, u64, Use<'_, ()>) -> Result<Option<()>, Refusal>,
    write: impl FnOnce(&K, &[u8]) -> Option<()>,
    flush: impl FnOnce(&K) -> Option<()>,
) -> Result<(), Refusal> {
    let (state, access) = match reset {
        Reset::Begin => (State::Active, KEY_SET_VALUE),
        Reset::Confirm => (State::Retired, REG_SAM_FLAGS(0)),
    };
    let hold_all = |found: Recorded<'_>, used: Use<'_, ()>| {
        let rest = || hold(found.expected, found.data_id, used);
        match reset {
            Reset::Begin => {
                let _guard = observe(found.expected)?;
                monitor(found.expected, found.monitor_id, Box::new(rest))
            }
            Reset::Confirm => rest(),
        }
    };
    recheck_in_order(state, access, name, service, read, hold_all, |found| {
        // All but the state stays as it was found.
        let record = match reset {
            Reset::Begin => Some(encode(State::Retired, name, service, found)?),
            Reset::Confirm => None,
        };
        Some(move |key, _: &HeldDirectory<'_>| {
            if let Some(record) = record {
                write(&key, &record)?;
            }
            flush(&key)
        })
    })
}

/// Checks once whether the active record of the storage location `name` in `root` names
/// the file `leaf`, and whether its data folder currently lists nothing but that file,
/// with all that `check_retired_file` checks for a retired record. Only an open handle
/// that conflicts with this check is noticed. The file may be empty or read-only. The
/// location's lock and data folder are held meanwhile and released before this returns.
/// Nothing is changed or flushed, the file's data is not read, and SQLite is not used.
///
/// This is for an administrator who looks into a setup that finished or may have been
/// interrupted. The caller must be a trusted, elevated installer or maintenance process
/// that does not impersonate anyone meanwhile. The service must be stopped and stay
/// disabled, whatever this returns. The database must be closed, with nobody using it,
/// and no other privileged process may change anything here meanwhile. `parent`, `root`,
/// `name` and `service` must be as `with_recorded_location` requires, and `leaf` must be
/// the one name that this installation fixes for its database. All of them must be known
/// independently of the record, the folder or what it lists. None of that is checked.
/// The service itself could not call this, as it may not list the folder.
///
/// `Busy` comes only from opening the lock file. `Unavailable` is anything else. It
/// includes a retired record, one that names no file or another one, a missing or
/// replaced file, one with a conflicting open handle, and any file beside it. Nothing
/// else is then tried, and neither says why setup stopped or what is there.
///
/// Success is only what Windows reported during this call, not all at one moment, and
/// may already be out of date. What `contents::only_file` says about its limits applies
/// here too, so other handles to the file can be missed. Success does not show that setup
/// finished, that the record is on the disk, or that no reset was asked for or started:
/// after an interruption or a power loss, the record can still or again be active. Nor
/// does it show who made the file or that its ID was not reused.
///
/// It also says nothing about the database. A missing journal may conceal data loss:
/// SQLite may have needed one that was moved or removed, and this then succeeds all the
/// same. A journal that is there is refused, but alone need not mean corruption: SQLite
/// can leave one behind, and may need it to recover. It must never be removed to make
/// this succeed.
///
/// No result is permission to enable the service, to open the file, with SQLite or
/// otherwise, to call this until it succeeds, or to bind, adopt, repair, reset or remove
/// anything. Each needs someone to compare it with what they know otherwise. Nothing
/// here relies on a result either. While the file is held, others can fail to open it,
/// and the calls to Windows can block.
pub fn check_active_file(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    leaf: &str,
) -> Result<(), Refusal> {
    check_file(State::Active, parent, root, name, service, leaf)
}

/// Checks once whether the data folder of the storage location `name` in `root`,
/// whose record is retired, currently lists nothing but one closed inventory file.
/// That must be the plain file `leaf`, spelled exactly so, with the file ID that
/// `bind_file` recorded for that name, on the location's volume, with a single link,
/// no other data stream, and the owner and rules that `matches_data_file` requires.
/// The location's lock and data folder are held meanwhile and released before this
/// returns. Nothing is changed or flushed, and the file's data is not read.
///
/// What `mark_for_reset` demands of its caller applies here too. Above all,
/// a reset of this very installation was asked for, the service is stopped and
/// stays disabled, and the database is closed. `leaf` must be the one name that
/// this installation fixes for its database, not one that a user chose. It must come
/// from a trusted source other than the record, the folder or what it lists. None
/// of that is checked. Windows must also let the caller list the folder and read
/// the file, which it does for Administrators.
///
/// `Busy` comes only from opening the lock file. `Unavailable` is anything else. It
/// includes an active record, which only `check_active_file` accepts, one that names no
/// file or another one, an empty data folder, a missing file, one with a conflicting
/// open handle, and any file beside it, even one that SQLite left to recover from. None
/// of these may lead to trying again until it works, to binding the file that is there,
/// or to repairing or removing anything: each needs someone to look into it.
///
/// Success is only what Windows reported during this call, not all at one moment,
/// and may already be out of date. Only those who take the lock are kept out, and
/// what `contents::only_file` says about its limits applies here too. Success does
/// not show that the record is retired on the disk, that the file is a valid
/// database, who made it, or that its ID was not reused. It is no permission to
/// delete anything or to enable the service. `remove_retired_file` does not rely on
/// it: it checks all of this again, and flushes the record again, under a lock and
/// holds that are kept until it is done. `observe_retired_file` accepts an empty folder
/// too, and tells the two apart. The calls to Windows can block.
pub fn check_retired_file(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    leaf: &str,
) -> Result<(), Refusal> {
    check_file(State::Retired, parent, root, name, service, leaf)
}

/// What `check_active_file` and `check_retired_file` do, each for a record in the one
/// `state` that it accepts.
fn check_file(
    state: State,
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    leaf: &str,
) -> Result<(), Refusal> {
    check_in_order(
        state,
        name,
        service,
        leaf,
        |access| read(parent, access, service),
        |expected, data_id, used| hold(root, name, service, expected, data_id, used),
        |key, data, id| {
            drop(key);
            holds_only(data, BoundFile { leaf, id }, service).then_some(())
        },
    )
}

/// Looks once at what the data folder shows in the storage location `name` in `root`,
/// whose record is retired and names the file `leaf`. This is meant for after a reset
/// that was interrupted or failed. The location's lock and data folder are held meanwhile and
/// released before this returns. Nothing is changed or flushed, and the file's data is
/// not read.
///
/// `File` means only that this call confirmed all that `check_retired_file` does. The
/// file may be empty, read-only or still mapped. `Empty` means only that the folder was
/// twice listed as empty. The file may have been removed, but also moved elsewhere, and
/// may still exist there. Neither shows how the folder got that way, how far a reset
/// came, or that the record is retired on the disk.
///
/// All that `check_retired_file` demands of its caller applies here too, and none of it
/// is checked either. Above all, an administrator explicitly asked for this very
/// installation to be reset, and the caller is a trusted, elevated maintenance process.
/// The service is stopped and stays disabled, even if the record turns out to be active,
/// the database is closed with nobody using it, and no other privileged process changes
/// anything here meanwhile. `parent`, `root`, `name`, `service` and `leaf` are known
/// independently of what is found here.
///
/// `Busy` comes only from opening the lock file. `Unavailable` is anything else, and
/// does not show whether the file is there. It includes an active record, a retired one
/// that names no file or another one, any other entry in the folder, a file that cannot
/// be opened or does not suit, one that is still going to be removed, and listings that
/// disagree.
///
/// No result is permission to enable the service, to call this until it says something
/// else, to call `remove_retired_file` again, to bind, adopt, repair or create anything,
/// or to take the reset for complete. Each needs someone to look into it.
///
/// This is only what Windows reported during this call, not all at one moment, and may
/// already be out of date. What `contents::only_file` says about its limits applies here
/// too: other streams, links, open handles and changes between or right after the
/// listings can all be missed. Nor does it show that the data was erased, who made the
/// file, that its ID was not reused, or what is left after a power loss. The calls to
/// Windows can block.
pub fn observe_retired_file(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    leaf: &str,
) -> Result<RetiredContents, Refusal> {
    check_in_order(
        State::Retired,
        name,
        service,
        leaf,
        |access| read(parent, access, service),
        |expected, data_id, used| hold(root, name, service, expected, data_id, used),
        |key, data, id| {
            drop(key);
            contents::only_file_or_empty(data.folder.as_handle(), leaf, id, |file| {
                matches_data_file(file, service)
            })
        },
    )
}

/// Tries once to remove the inventory file `leaf` from the data folder of the storage
/// location `name` in `root`, whose record is retired. The record is first flushed to
/// the disk again. Then all that `check_retired_file` checks is checked again, and
/// the file is removed through the very handle that this was done with. At the end the
/// data folder must list nothing. The location's lock and data folder are held from
/// before the record is read again until after that, and released before this returns.
///
/// Nothing else is changed or removed: not the record, which stays retired and still
/// names the file, nor the folders, the lock or any other file. A file found to be
/// read-only or beside another one is left as it is.
///
/// The caller must be a trusted, elevated maintenance process, and an administrator
/// must have explicitly asked for this very installation to be reset. Neither an
/// earlier `check_retired_file` nor `Reset::Confirm` stands in for that. The service
/// must be stopped, and stay disabled whatever this returns and even if the process
/// ends before it does. The database must be closed, with nobody using it, and no
/// other privileged process may change anything here meanwhile. `parent`, `root`,
/// `name`, `service` and `leaf` must be as `check_retired_file` requires. None of that
/// is checked, and that Windows lets the caller do this does not show it.
///
/// `Busy` comes only from opening the lock file, with nothing changed. `Unavailable`
/// is anything else. The file may then be unchanged, already gone, or still there but
/// going to be removed once some other handle or mapping is gone. The same is true if
/// the process ends before this returns. That must never lead to trying again, to
/// adopting, repairing or creating anything, or to enabling the service: it needs
/// someone to look into it. `observe_retired_file` can show them what is there, but
/// permits none of this either.
///
/// Success means only that Windows accepted the removal and that the folder then
/// listed nothing. It does not show that this lasts, such as after a power loss, that
/// the data was erased from the disk, who made the file, that its ID was not or will
/// not be reused, or that nobody else was using it. The checks and the removal are not
/// one step for Windows. What `contents::only_file` says about its limits applies here
/// too: other streams, links, handles used only for attributes, mappings and changes
/// by privileged processes can all be missed. Success is no permission to enable the
/// service or to use the location again. The calls to Windows can block, and flushing
/// can hold up others that write to the same part of the registry.
#[must_use = "on failure the file may or may not be removed, now or later"]
pub fn remove_retired_file(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    leaf: &str,
) -> Result<(), Refusal> {
    remove_in_order(
        name,
        service,
        leaf,
        |access| read(parent, access, service),
        |expected, data_id, used| hold(root, name, service, expected, data_id, used),
        flush,
        |data, id| {
            contents::remove_only_file(data.folder.as_handle(), leaf, id, |file| {
                matches_data_file(file, service)
            })
        },
    )
}

/// Runs the steps of `remove_retired_file` in order, stopping at the first that
/// fails: those of `check_in_order`, with `flush` right before the file is looked at.
/// Only a retired record is ever used. `remove` is given the recorded file ID.
fn remove_in_order<K>(
    name: &str,
    service: &[u32; 5],
    leaf: &str,
    read: impl Fn(REG_SAM_FLAGS) -> Option<(K, Value)>,
    hold: impl FnOnce(ExpectedLocation, u64, Use<'_, ()>) -> Result<Option<()>, Refusal>,
    flush: impl FnOnce(&K) -> Option<()>,
    remove: impl FnOnce(&HeldDirectory<'_>, u64) -> bool,
) -> Result<(), Refusal> {
    check_in_order(
        State::Retired,
        name,
        service,
        leaf,
        read,
        hold,
        |key, data, id| {
            flush(&key)?;
            drop(key);
            remove(data, id).then_some(())
        },
    )
}

/// Runs the steps of `check_active_file`, `check_retired_file` or `observe_retired_file`
/// in order, stopping at the first that fails. Nothing is read for an invalid `leaf`, and
/// nothing is held unless the record names that very file. Only a record in `state` is
/// used, and the key is only ever opened to read. `check` is given the key as it was
/// opened the second time and the recorded file ID, and its result is returned.
fn check_in_order<K, R>(
    state: State,
    name: &str,
    service: &[u32; 5],
    leaf: &str,
    read: impl Fn(REG_SAM_FLAGS) -> Option<(K, Value)>,
    hold: impl FnOnce(ExpectedLocation, u64, Use<'_, R>) -> Result<Option<R>, Refusal>,
    check: impl FnOnce(K, &HeldDirectory<'_>, u64) -> Option<R>,
) -> Result<R, Refusal> {
    if !inspect::valid_name(leaf) {
        return Err(Refusal::Unavailable);
    }
    recheck_in_order(
        state,
        REG_SAM_FLAGS(0),
        name,
        service,
        read,
        |found, used| hold(found.expected, found.data_id, used),
        |found| {
            let BoundFile { id, .. } = found.file.filter(|file| file.leaf == leaf)?;
            Some(move |key, data: &HeldDirectory<'_>| check(key, data, id))
        },
    )
}

/// Reads a record in `state` to learn what to hold, holds that, and then reads
/// the record again. `prepare` is given what the first read found, before anything
/// is held. It either refuses that or returns what to do later, which is called only
/// if the record is still exactly the same, with the key opened the second time and
/// the data folder, while all is still held. Stops at the first step that fails.
/// `hold` is given what the first read found too, so all it holds is from one record.
///
/// `read` is given the access to ask for besides reading: none the first time,
/// then `access`.
fn recheck_in_order<K, R, U: FnOnce(K, &HeldDirectory<'_>) -> Option<R>>(
    state: State,
    access: REG_SAM_FLAGS,
    name: &str,
    service: &[u32; 5],
    read: impl Fn(REG_SAM_FLAGS) -> Option<(K, Value)>,
    hold: impl FnOnce(Recorded<'_>, Use<'_, R>) -> Result<Option<R>, Refusal>,
    prepare: impl FnOnce(Recorded<'_>) -> Option<U>,
) -> Result<R, Refusal> {
    // The first key is closed again here.
    let (_, found) = read(REG_SAM_FLAGS(0)).ok_or(Refusal::Unavailable)?;
    let (kind, record) = &found;
    let recorded = decode(state, *kind, record, name, service).ok_or(Refusal::Unavailable)?;
    let use_it = prepare(recorded).ok_or(Refusal::Unavailable)?;
    let recheck = |data: &HeldDirectory<'_>| {
        let (key, again) = read(access)?;
        if again != found {
            return None;
        }
        use_it(key, data)
    };
    hold(recorded, Box::new(recheck))?.ok_or(Refusal::Unavailable)
}

/// Calls `use_it` with the data folder while it and the location's lock are held.
fn hold<R>(
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    expected: ExpectedLocation,
    data_id: u64,
    use_it: Use<'_, R>,
) -> Result<Option<R>, Refusal> {
    with_locked_location(root, name, expected, service, |location| {
        use_it(&location.hold_data(DATA, data_id)?)
    })
}

/// The owner, Administrators, and the protected rules that `key_fits` requires,
/// as text that `service` only adds numbers to.
fn rules([a, b, c, d, e]: &[u32; 5]) -> String {
    format!("O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;0x20001;;;S-1-5-80-{a}-{b}-{c}-{d}-{e})")
}

/// Creates the key in `parent` with its final owner and rules, and returns it if
/// it is new and has them. An existing key is left as it is.
fn reserve(parent: &Owned<HKEY>, service: &[u32; 5]) -> Option<Owned<HKEY>> {
    let descriptor = setup::descriptor(&rules(service))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        ..Default::default()
    };
    let access = KEY_QUERY_VALUE | KEY_SET_VALUE | REG_SAM_FLAGS(READ_CONTROL.0) | KEY_WOW64_64KEY;
    let mut key = HKEY::default();
    let mut disposition = REG_CREATE_KEY_DISPOSITION::default();
    // SAFETY: the name ends in a NUL, the attributes and their descriptor outlive
    // the call, the outputs are live locals, and the parent is borrowed open.
    let status = unsafe {
        RegCreateKeyExW(
            **parent,
            KEY,
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            access,
            Some(&attributes),
            &mut key,
            Some(&mut disposition),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    // SAFETY: the successful call returned this new handle, adopted exactly once.
    let key = unsafe { Owned::new(key) };
    (disposition == REG_CREATED_NEW_KEY && matches_key(&key, service)).then_some(key)
}

/// Writes `record` as the key's value.
fn write(key: &Owned<HKEY>, record: &[u8]) -> Option<()> {
    // SAFETY: the name ends in a NUL, and it and the record outlive the call. The
    // key is borrowed open.
    let status = unsafe { RegSetValueExW(**key, VALUE, None, REG_BINARY, Some(record)) };
    (status == ERROR_SUCCESS).then_some(())
}

/// Has Windows write the key's part of the registry to the disk.
fn flush(key: &Owned<HKEY>) -> Option<()> {
    // SAFETY: the key is borrowed open.
    let status = unsafe { RegFlushKey(**key) };
    (status == ERROR_SUCCESS).then_some(())
}

/// Opens the key in `parent` to read its value, owner and rules, and for `access`
/// besides. If it is a link, that itself is opened.
fn open(parent: &Owned<HKEY>, access: REG_SAM_FLAGS) -> Result<Owned<HKEY>, WIN32_ERROR> {
    let access = access | KEY_QUERY_VALUE | REG_SAM_FLAGS(READ_CONTROL.0) | KEY_WOW64_64KEY;
    let mut key = HKEY::default();
    // SAFETY: the name ends in a NUL, the output is a live local, and the parent
    // is borrowed open.
    let status = unsafe {
        RegOpenKeyExW(
            **parent,
            KEY,
            Some(REG_OPTION_OPEN_LINK.0),
            access,
            &mut key,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(status);
    }
    // SAFETY: the successful call returned this new handle, adopted exactly once.
    Ok(unsafe { Owned::new(key) })
}

/// Opens the key in `parent` as `open` does and reads its value, if the key has
/// the owner and rules for `service`. The value itself is not checked.
fn read(
    parent: &Owned<HKEY>,
    access: REG_SAM_FLAGS,
    service: &[u32; 5],
) -> Option<(Owned<HKEY>, Value)> {
    let key = open(parent, access).ok()?;
    if !matches_key(&key, service) {
        return None;
    }
    let mut record = [0; MAX_BYTES];
    let mut bytes = MAX_BYTES as u32;
    let mut kind = REG_VALUE_TYPE::default();
    // SAFETY: the name ends in a NUL, `record` is a live local of `bytes` bytes,
    // as are the other outputs, and the key is open.
    let status = unsafe {
        RegQueryValueExW(
            *key,
            VALUE,
            None,
            Some(&mut kind),
            Some(record.as_mut_ptr()),
            Some(&mut bytes),
        )
    };
    // A longer value also fails.
    if status != ERROR_SUCCESS {
        return None;
    }
    let record = record.get(..bytes as usize)?.to_vec();
    Some((key, (kind, record)))
}

/// The record of a location, all numbers little-endian: the `State`, the version, the
/// service, the volume, the file IDs of the top folder, the locks' folder, the owner
/// lock's file, the data folder's parent, the data folder and the monitor lock's file,
/// then the location's name in UTF-8. With a file, a zero, its ID, its name in UTF-8 and
/// another zero follow, so that a name cut short is not taken for another. `None` if a
/// name is invalid or the IDs are unusable or not all different.
fn encode(state: State, name: &str, service: &[u32; 5], recorded: Recorded<'_>) -> Option<Vec<u8>> {
    let Recorded {
        expected:
            ExpectedLocation {
                location_id,
                lock,
                inventory_id,
            },
        data_id,
        monitor_id,
        file,
    } = recorded;
    let ids = [
        location_id,
        lock.parent_id,
        lock.file_id,
        inventory_id,
        data_id,
        monitor_id,
    ];
    let usable = |(index, id)| ![0, u64::MAX].contains(id) && !ids[..index].contains(id);
    if !inspect::valid_name(name) || !ids.iter().enumerate().all(usable) {
        return None;
    }
    if let Some(BoundFile { leaf, id }) = file
        && (!inspect::valid_name(leaf) || !usable((ids.len(), &id)))
    {
        return None;
    }
    let mut record = state.magic().to_vec();
    record.push(if file.is_some() { BOUND } else { UNBOUND });
    record.extend(service.iter().flat_map(|part| part.to_le_bytes()));
    record.extend(lock.volume.to_le_bytes());
    record.extend(ids.iter().flat_map(|id| id.to_le_bytes()));
    record.extend(name.as_bytes());
    if let Some(BoundFile { leaf, id }) = file {
        record.push(0);
        record.extend(id.to_le_bytes());
        record.extend(leaf.as_bytes());
        record.push(0);
    }
    Some(record)
}

/// What a value of type `kind` records, if it is exactly what `encode` returns
/// for `state`, `name`, `service` and some volume, IDs and file or none.
fn decode<'a>(
    state: State,
    kind: REG_VALUE_TYPE,
    record: &'a [u8],
    name: &str,
    service: &[u32; 5],
) -> Option<Recorded<'a>> {
    if kind != REG_BINARY {
        return None;
    }
    let volume = u32::from_le_bytes(record.get(VOLUME_AT..IDS_AT)?.try_into().ok()?);
    let ids: [[u8; 8]; 6] = record.get(IDS_AT..NAME_AT)?.as_chunks().0.try_into().ok()?;
    let [
        location_id,
        parent_id,
        file_id,
        inventory_id,
        data_id,
        monitor_id,
    ] = ids.map(u64::from_le_bytes);
    let expected = ExpectedLocation {
        location_id,
        lock: ExpectedLock {
            volume,
            parent_id,
            file_id,
        },
        inventory_id,
    };
    let file = match record[NAME_AT..].strip_prefix(name.as_bytes())? {
        [] => None,
        [0, rest @ ..] => {
            let (id, leaf) = rest.split_first_chunk()?;
            Some(BoundFile {
                leaf: str::from_utf8(leaf.strip_suffix(&[0])?).ok()?,
                id: u64::from_le_bytes(*id),
            })
        }
        _ => return None,
    };
    let recorded = Recorded {
        expected,
        data_id,
        monitor_id,
        file,
    };
    // Checks all the rest, including the version and the length.
    (encode(state, name, service, recorded)? == record).then_some(recorded)
}

/// Whether `key`, opened with `READ_CONTROL`, is owned by Administrators and has
/// exactly the protected rules proposed for `service`. The group, any audit rules
/// and an integrity label are not checked.
fn matches_key(key: &Owned<HKEY>, service: &[u32; 5]) -> bool {
    let mut descriptor = [0; ROLE_UNITS];
    let mut bytes = ROLE_BYTES as u32;
    // SAFETY: `descriptor` is a live local of `bytes` bytes, aligned for a
    // self-relative descriptor, and the key is borrowed open.
    let status = unsafe {
        RegGetKeySecurity(
            **key,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(PSECURITY_DESCRIPTOR(descriptor.as_mut_ptr().cast())),
            &mut bytes,
        )
    };
    status == ERROR_SUCCESS && key_fits(bytes, &descriptor, service)
}

/// Whether the descriptor, reported as `bytes` long, is that of the key set up
/// for `service`. It is as long as that of a `Role`, but Windows reports a key's
/// owner after its rules.
fn key_fits(bytes: u32, descriptor: &[u32; ROLE_UNITS], service: &[u32; 5]) -> bool {
    let &[a, b, c, d, e] = service;
    let header = [
        // Revision 1 and control 0x9004: self-relative, with a protected DACL.
        0x9004_0001,
        // Offsets of the owner, group, SACL and DACL. Never followed.
        112,
        0,
        0,
        20,
        // The DACL: revision 2, 92 bytes and 3 rules.
        0x005C_0002,
        3,
    ];
    // BUILTIN\Administrators.
    let owner = [TWO_PARTS, NT, 32, 544];
    // Laid out as a folder's, all without flags.
    let mut expected: [&[u32]; 3] = [
        // SYSTEM and Administrators: full access.
        &[0x0014_0000, 0x000F_003F, ONE_PART, NT, 18],
        &[0x0018_0000, 0x000F_003F, TWO_PARTS, NT, 32, 544],
        // The service: read values and permissions.
        &[0x0028_0000, 0x0002_0001, SIX_PARTS, NT, 80, a, b, c, d, e],
    ];
    bytes as usize == ROLE_BYTES
        && descriptor
            .strip_prefix(&header)
            .and_then(|rest| rest.strip_suffix(&owner))
            .is_some_and(|rules| each_once(rules, &mut expected))
}

/// Nothing here may write to the registry. With enough rights, as in CI, setup
/// with a valid name would, so it is only ever tried with an invalid one.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer_directory::{
        Reset, acquire_observation_guard, bind_file, check_active_file, check_retired_file,
        create_inventory_file, install_location, mark_for_reset, observe_retired_file,
        remove_retired_file,
        tests::{Fixture, NAME, OTHER, allow, converted, service_sid, sid},
        with_guarded_monitor, with_recorded_location, with_recorded_monitor,
    };
    use std::{
        cell::RefCell,
        fs::{self, File},
        panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    };
    use windows::Win32::{
        Foundation::ERROR_FILE_NOT_FOUND,
        System::Registry::{
            HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, REG_NONE, REG_QWORD, REG_SZ,
        },
    };

    /// What `record` holds: the bytes 1 to 72 in order. `bound` goes on to 80.
    const SERVICE: [u32; 5] = [
        0x0403_0201,
        0x0807_0605,
        0x0C0B_0A09,
        0x100F_0E0D,
        0x1413_1211,
    ];
    const VOLUME: u32 = 0x1817_1615;
    const IDS: [u64; 6] = [
        0x201F_1E1D_1C1B_1A19,
        0x2827_2625_2423_2221,
        0x302F_2E2D_2C2B_2A29,
        0x3837_3635_3433_3231,
        0x403F_3E3D_3C3B_3A39,
        0x4847_4645_4443_4241,
    ];

    /// Of the file in the data folder.
    const FILE_ID: u64 = 0x504F_4E4D_4C4B_4A49;
    /// Where it starts in a record of `NAME`, after the zero.
    const FILE_ID_AT: usize = NAME_AT + NAME.len() + 1;

    /// The record of `name`, written without `encode`.
    fn record(name: &str) -> Vec<u8> {
        let numbers: Vec<u8> = (1..=72).collect();
        [b"SWR\x03", &numbers[..], name.as_bytes()].concat()
    }

    /// Records of `NAME` as they were before they named the monitor lock, byte for byte:
    /// without a file, and with `OTHER`.
    const OLD_UNBOUND: &[u8; 72] = b"SWR\x01\
        \x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10\
        \x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F\x20\
        \x21\x22\x23\x24\x25\x26\x27\x28\x29\x2A\x2B\x2C\x2D\x2E\x2F\x30\
        \x31\x32\x33\x34\x35\x36\x37\x38\x39\x3A\x3B\x3C\x3D\x3E\x3F\x40data";
    const OLD_BOUND: &[u8; 87] = b"SWR\x02\
        \x01\x02\x03\x04\x05\x06\x07\x08\x09\x0A\x0B\x0C\x0D\x0E\x0F\x10\
        \x11\x12\x13\x14\x15\x16\x17\x18\x19\x1A\x1B\x1C\x1D\x1E\x1F\x20\
        \x21\x22\x23\x24\x25\x26\x27\x28\x29\x2A\x2B\x2C\x2D\x2E\x2F\x30\
        \x31\x32\x33\x34\x35\x36\x37\x38\x39\x3A\x3B\x3C\x3D\x3E\x3F\x40data\
        \0\x41\x42\x43\x44\x45\x46\x47\x48other\0";

    /// The same with a file, also written without `encode`.
    fn bound(name: &str, leaf: &str) -> Vec<u8> {
        bound_bytes(name, leaf.as_bytes())
    }

    fn bound_bytes(name: &str, leaf: &[u8]) -> Vec<u8> {
        let numbers: Vec<u8> = (73..=80).collect();
        let start = [b"SWR\x04", &record(name)[4..]].concat();
        [&start[..], &[0], &numbers[..], leaf, &[0]].concat()
    }

    /// The same as `active` once retired, also written without `encode`.
    fn retired(active: &[u8]) -> Vec<u8> {
        [b"SWX", &active[3..]].concat()
    }

    /// What `create_location` returns for these, in the order recorded.
    fn location(volume: u32, ids: [u64; 6]) -> NewLocation {
        let [
            location_id,
            parent_id,
            file_id,
            inventory_id,
            data_id,
            monitor_id,
        ] = ids;
        let expected = ExpectedLocation {
            location_id,
            lock: ExpectedLock {
                volume,
                parent_id,
                file_id,
            },
            inventory_id,
        };
        NewLocation {
            expected,
            data_id,
            monitor_id,
        }
    }

    fn encoded(
        state: State,
        name: &str,
        (volume, ids, file): (u32, [u64; 6], Option<BoundFile<'_>>),
    ) -> Option<Vec<u8>> {
        let NewLocation {
            expected,
            data_id,
            monitor_id,
        } = location(volume, ids);
        let recorded = Recorded {
            expected,
            data_id,
            monitor_id,
            file,
        };
        encode(state, name, &SERVICE, recorded)
    }

    /// The volume, IDs and file read from `record`.
    fn decoded<'a>(
        state: State,
        record: &'a [u8],
        name: &str,
    ) -> Option<(u32, [u64; 6], Option<BoundFile<'a>>)> {
        let Recorded {
            expected,
            data_id,
            monitor_id,
            file,
        } = decode(state, REG_BINARY, record, name, &SERVICE)?;
        let lock = expected.lock;
        let ids = [
            expected.location_id,
            lock.parent_id,
            lock.file_id,
            expected.inventory_id,
            data_id,
            monitor_id,
        ];
        Some((lock.volume, ids, file))
    }

    /// The file `leaf` as `bound` writes it.
    fn file(leaf: &str) -> Option<BoundFile<'_>> {
        Some(BoundFile { leaf, id: FILE_ID })
    }

    #[test]
    fn a_record_has_one_exact_form() {
        let longest = "\u{754C}".repeat(inspect::MAX_NAME_UNITS);
        assert_eq!(MAX_BYTES, 1616);
        assert_eq!(bound(&longest, &longest).len(), MAX_BYTES);
        let (active, gone) = (State::Active, State::Retired);
        let names = [NAME, "Stillwatch Daten \u{E4}\u{1F512}", &longest];
        for name in names {
            let unbound = (record(name), (VOLUME, IDS, None));
            let bound = names.map(|leaf| (bound(name, leaf), (VOLUME, IDS, file(leaf))));
            for (record, holds) in [unbound].into_iter().chain(bound) {
                assert_eq!(encoded(active, name, holds).as_ref(), Some(&record));
                assert_eq!(decoded(active, &record, name), Some(holds));
                // Once retired, only the third byte differs. Neither is read as
                // the other.
                let retired = retired(&record);
                assert_eq!(encoded(gone, name, holds).as_ref(), Some(&retired));
                assert_eq!(decoded(gone, &retired, name), Some(holds));
                assert_eq!(decoded(active, &retired, name), None);
                assert_eq!(decoded(gone, &record, name), None);
            }
        }
        // Any volume is possible.
        for volume in [0, u32::MAX] {
            let holds = (volume, IDS, None);
            let record = encoded(active, NAME, holds).unwrap();
            assert_eq!(decoded(active, &record, NAME), Some(holds));
        }
    }

    /// The volume, the IDs and the file's name can only be told from others by
    /// looking for them, so those changed are read as changed or refused. Anything
    /// else is refused.
    #[test]
    fn every_bit_of_a_record_counts() {
        let numbers = VOLUME_AT..NAME_AT;
        let leaf_at = FILE_ID_AT + 8;
        for (record, holds) in [
            (record(NAME), (VOLUME, IDS, None)),
            (bound(NAME, OTHER), (VOLUME, IDS, file(OTHER))),
        ] {
            for bit in 0..record.len() * 8 {
                let mut changed = record.clone();
                changed[bit / 8] ^= 1 << (bit % 8);
                let found = decoded(State::Active, &changed, NAME);
                assert_ne!(found, Some(holds), "bit {bit}");
                let byte = bit / 8;
                if !(leaf_at..leaf_at + OTHER.len()).contains(&byte) {
                    let number = numbers.contains(&byte) || (FILE_ID_AT..leaf_at).contains(&byte);
                    assert_eq!(found.is_some(), number, "bit {bit}");
                }
            }
        }
    }

    /// Above all, a file's name cut short is not another name, and a record cut
    /// down to its location is not one without a file.
    #[test]
    fn a_record_of_another_length_version_or_type_is_refused() {
        let active = State::Active;
        for record in [record(NAME), bound(NAME, OTHER)] {
            for length in 0..record.len() {
                let found = decoded(active, &record[..length], NAME);
                assert_eq!(found, None, "{length} bytes");
            }
            for trailing in [0, b'a'] {
                let longer = [&record[..], &[trailing]].concat();
                assert_eq!(decoded(active, &longer, NAME), None);
            }
            for version in (0..=u8::MAX).filter(|&version| version != record[3]) {
                let mut other = record.clone();
                other[3] = version;
                assert_eq!(decoded(active, &other, NAME), None, "version {version}");
            }
            for kind in [REG_NONE, REG_SZ, REG_QWORD] {
                let found = decode(active, kind, &record, NAME, &SERVICE);
                assert!(found.is_none(), "{kind:?}");
            }
        }
    }

    /// Nothing is held for one, let alone written or flushed. Nor is one accepted with
    /// a current version.
    #[test]
    fn a_record_from_before_the_monitor_lock_is_refused() {
        let refused = (Err(Refusal::Unavailable), vec!["read"]);
        for old in [&OLD_UNBOUND[..], OLD_BOUND] {
            for record in [old.to_vec(), retired(old)] {
                for version in [old[3], UNBOUND, BOUND] {
                    let mut record = record.clone();
                    record[3] = version;
                    for state in [State::Active, State::Retired] {
                        assert_eq!(decoded(state, &record, NAME), None, "{record:?}");
                    }
                }
                let steps = || Steps::unchanged((REG_BINARY, record.clone()));
                assert_eq!(steps().used(), refused);
                assert_eq!(steps().bound("new", FILE_ID), refused);
                for reset in [Reset::Begin, Reset::Confirm] {
                    assert_eq!(steps().marked(reset), refused, "{reset:?}");
                }
                for state in [State::Active, State::Retired] {
                    assert_eq!(steps().checked(state, OTHER), refused, "{state:?}");
                }
                let monitored = (Err(Refusal::Unavailable), vec!["read", "close"]);
                assert_eq!(steps().monitored(), monitored);
            }
        }
    }

    #[test]
    fn a_record_for_another_service_or_name_is_refused() {
        let active = State::Active;
        let long = "n".repeat(inspect::MAX_NAME_UNITS + 1);
        for record in [record(NAME), bound(NAME, OTHER)] {
            for part in 0..5 {
                let mut other = SERVICE;
                other[part] ^= 1 << 31;
                let found = decode(active, REG_BINARY, &record, NAME, &other);
                assert!(found.is_none(), "part {part}");
            }
            for other in ["DATA", "dat", "data2", OTHER] {
                assert_eq!(decoded(active, &record, other), None, "{other}");
            }
        }
        // Not even if the record agrees.
        for invalid in ["", "data\\other", "data.", "da\0ta", &long] {
            let unbound = (VOLUME, IDS, None);
            assert_eq!(encoded(active, invalid, unbound), None, "{invalid}");
            assert_eq!(decoded(active, &record(invalid), invalid), None);
            let named = (VOLUME, IDS, file(invalid));
            assert_eq!(encoded(active, NAME, named), None, "{invalid}");
            assert_eq!(decoded(active, &bound(NAME, invalid), NAME), None);
        }
        assert_eq!(decoded(active, &bound_bytes(NAME, b"\xFF"), NAME), None);
    }

    #[test]
    fn unusable_or_repeated_ids_are_neither_recorded_nor_read() {
        let active = State::Active;
        let all = [&IDS[..], &[FILE_ID]].concat();
        for index in 0..7 {
            let others = (0..7).filter(|&other| other != index);
            for id in others.map(|other| all[other]).chain([0, u64::MAX]) {
                let (mut ids, mut named) = (IDS, file(OTHER));
                let mut record = bound(NAME, OTHER);
                let at = if index < 6 {
                    ids[index] = id;
                    IDS_AT + index * 8
                } else {
                    named = Some(BoundFile { leaf: OTHER, id });
                    FILE_ID_AT
                };
                record[at..][..8].copy_from_slice(&id.to_le_bytes());
                let holds = (VOLUME, ids, named);
                assert_eq!(encoded(active, NAME, holds), None, "{index} {id:#x}");
                assert_eq!(decoded(active, &record, NAME), None, "{index} {id:#x}");
                // Without a file, its ID does not matter.
                if index < 6 && id != FILE_ID {
                    record[3] = UNBOUND;
                    record.truncate(NAME_AT + NAME.len());
                    let holds = (VOLUME, ids, None);
                    assert_eq!(encoded(active, NAME, holds), None, "{index} {id:#x}");
                    assert_eq!(decoded(active, &record, NAME), None, "{index} {id:#x}");
                }
            }
        }
    }

    /// SYSTEM, Administrators, the service.
    fn key_rules() -> [Vec<u8>; 3] {
        let service = KEY_QUERY_VALUE.0 | READ_CONTROL.0;
        [
            allow(0, KEY_ALL_ACCESS.0, &sid(5, &[18])),
            allow(0, KEY_ALL_ACCESS.0, &sid(5, &[32, 544])),
            allow(0, service, &service_sid(SERVICE)),
        ]
    }

    /// A key's descriptor holding three `rules` of the usual total size, laid out
    /// as measured on Windows.
    fn key_descriptor(rules: &[Vec<u8>; 3]) -> [u32; ROLE_UNITS] {
        let header = [0x9004_0001_u32, 112, 0, 0, 20, 0x005C_0002, 3];
        let header = header.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        let bytes = [header, rules.concat(), sid(5, &[32, 544])].concat();
        let units: &[[u8; 4]; ROLE_UNITS] = bytes.as_chunks().0.try_into().unwrap();
        units.map(u32::from_le_bytes)
    }

    #[test]
    fn a_key_may_have_its_rules_in_any_order() {
        let [system, administrators, service] = key_rules();
        for rules in [
            [&system, &administrators, &service],
            [&system, &service, &administrators],
            [&administrators, &system, &service],
            [&administrators, &service, &system],
            [&service, &system, &administrators],
            [&service, &administrators, &system],
        ] {
            let units = key_descriptor(&rules.map(Vec::clone));
            assert!(key_fits(128, &units, &SERVICE));
        }
    }

    /// Covers the owner, that the rules are protected, their number and all their
    /// flags and rights.
    #[test]
    fn every_bit_and_the_size_of_a_key_descriptor_count() {
        let units = key_descriptor(&key_rules());
        for bit in 0..ROLE_BYTES * 8 {
            let mut changed = units;
            changed[bit / 32] ^= 1 << (bit % 32);
            assert!(!key_fits(128, &changed, &SERVICE), "bit {bit}");
        }
        for bytes in [0, 124, 127, 129, 132, u32::MAX] {
            assert!(!key_fits(bytes, &units, &SERVICE), "{bytes} bytes");
        }
    }

    #[test]
    fn the_key_is_created_with_the_owner_and_rules_that_are_checked() {
        for service in [SERVICE, [0, u32::MAX, 1, u32::MAX - 1, 2], [u32::MAX; 5]] {
            let (control, owner, dacl) = converted(&rules(&service));
            // As Windows reports it for a key.
            let units = [&[control, 112, 0, 0, 20], &dacl[..], &owner].concat();
            let units = units[..].try_into().unwrap();
            assert!(key_fits(128, units, &service), "{service:?}");
        }
    }

    /// Runs the real sequence with steps that only note that they ran, of which
    /// the one numbered `fails` fails.
    fn steps(name: &str, ids: [u64; 6], fails: usize) -> (Option<()>, Vec<&'static str>) {
        let ran = RefCell::new(Vec::new());
        let step = |number, label| {
            ran.borrow_mut().push(label);
            (number != fails).then_some(())
        };
        let installed = install_in_order(
            name,
            &SERVICE,
            || step(0, "reserve").map(|()| "key"),
            || step(1, "create").map(|()| location(VOLUME, ids)),
            |key, written| {
                // Each ID has bytes of its own, so none can have another's place.
                assert_eq!((*key, written), ("key", &record(name)[..]));
                step(2, "write")
            },
        );
        (installed, ran.into_inner())
    }

    #[test]
    fn setup_stops_at_the_first_step_that_fails() {
        let all = ["reserve", "create", "write"];
        for fails in 0..3 {
            assert_eq!(steps(NAME, IDS, fails), (None, all[..=fails].to_vec()));
        }
        assert_eq!(steps(NAME, IDS, 3), (Some(()), all.to_vec()));
        // Nothing is written for IDs that could not be read back.
        let mut same_locks = IDS;
        same_locks[5] = IDS[2];
        for repeated in [[IDS[0]; 6], same_locks] {
            assert_eq!(steps(NAME, repeated, 3), (None, all[..2].to_vec()));
        }
        // Nothing at all is done for an invalid name.
        assert_eq!(steps("data\\other", IDS, 3), (None, Vec::new()));
    }

    /// Runs the real sequences on two values, the first and second read, with steps
    /// that only note that they ran. The hold named `refuses`, which is that of the
    /// location unless changed, is refused with `refusal`, and the step named `fails` fails.
    struct Steps {
        values: [Option<Value>; 2],
        refusal: Option<Refusal>,
        refuses: &'static str,
        fails: &'static str,
        ran: RefCell<Vec<&'static str>>,
    }

    impl Steps {
        fn new(first: Value, second: Option<Value>) -> Self {
            Self {
                values: [Some(first), second],
                refusal: None,
                refuses: "hold",
                fails: "",
                ran: RefCell::default(),
            }
        }

        /// The same value both times.
        fn unchanged(value: Value) -> Self {
            Self::new(value.clone(), Some(value))
        }

        fn step(&self, label: &'static str) -> Option<()> {
            self.ran.borrow_mut().push(label);
            (label != self.fails).then_some(())
        }

        /// Notes that something is held, unless that is refused.
        fn take(&self, label: &'static str) -> Result<(), Refusal> {
            if let Some(refusal) = self.refusal.filter(|_| label == self.refuses) {
                return Err(refusal);
            }
            self.step(label);
            Ok(())
        }

        /// The key returned is the access asked for.
        fn read(&self, access: REG_SAM_FLAGS) -> Option<(REG_SAM_FLAGS, Value)> {
            let again = self.ran.borrow().contains(&"hold");
            let label = match access {
                REG_SAM_FLAGS(0) => "read",
                KEY_SET_VALUE => "read to write",
                _ => panic!("{access:?}"),
            };
            self.step(label)?;
            Some((access, self.values[usize::from(again)].clone()?))
        }

        fn hold<R>(
            &self,
            expected: ExpectedLocation,
            data_id: u64,
            use_it: Use<'_, R>,
        ) -> Result<Option<R>, Refusal> {
            assert_eq!((expected.lock.volume, data_id), (VOLUME, IDS[4]));
            self.take("hold")?;
            // Stands in for the data folder, which only an administrator could set
            // up as expected.
            let file = File::open("NUL").unwrap();
            let used = use_it(&HeldDirectory {
                folder: file.try_clone().unwrap().into(),
                _parent: file.as_handle(),
            });
            self.step("release");
            Ok(used)
        }

        /// As `with_recorded_location` does.
        fn used(self) -> (Result<(), Refusal>, Vec<&'static str>) {
            let used = use_in_order(
                NAME,
                &SERVICE,
                |access| self.read(access),
                |expected, data_id, use_it| self.hold(expected, data_id, use_it),
                |_| {
                    self.step("use");
                },
            );
            (used, self.ran.into_inner())
        }

        /// As `with_recorded_monitor` does, but with no lock at all, which only an
        /// administrator could set up as expected.
        fn monitored(self) -> (Result<(), Refusal>, Vec<&'static str>) {
            /// Notes when it is closed.
            struct Key<'a>(&'a Steps);
            impl Drop for Key<'_> {
                fn drop(&mut self) {
                    self.0.step("close");
                }
            }
            let used = monitor_in_order(
                NAME,
                &SERVICE,
                |access| {
                    assert_eq!(access, REG_SAM_FLAGS(0));
                    let (_, value) = self.read(access)?;
                    Some((Key(&self), value))
                },
                |expected, monitor_id, unchanged| {
                    let lock = expected.lock;
                    let found = [expected.location_id, lock.parent_id, monitor_id];
                    assert_eq!((lock.volume, found), (VOLUME, [IDS[0], IDS[1], IDS[5]]));
                    self.take("hold")?;
                    let used = unchanged().then(|| {
                        self.step("use");
                    });
                    self.step("release");
                    Ok(used)
                },
            );
            (used, self.ran.into_inner())
        }

        /// As `with_guarded_monitor` does, with a guard and a lock that only note when they
        /// are taken and released. `run` is only told whether it has the lock.
        fn guarded<R>(&self, run: impl FnOnce(Result<(), Refusal>) -> R) -> Result<R, Refusal> {
            /// Notes when it is released.
            struct Held<'a>(&'a Steps, &'static str);
            impl Drop for Held<'_> {
                fn drop(&mut self) {
                    self.0.step(self.1);
                }
            }
            guarded_in_order(
                run,
                || self.take("guard").map(|()| Held(self, "release guard")),
                |_, run| {
                    self.take("monitor")?;
                    let _lock = Held(self, "release monitor");
                    Ok(run.take().unwrap()(Ok(())))
                },
                |_, run, refusal| run(Err(refusal)),
            )
        }

        /// As `create_inventory_file` does, for a file that is said to be on `volume`
        /// with ID `id`.
        fn created(
            self,
            leaf: &str,
            volume: u32,
            id: u64,
        ) -> (Result<u64, Refusal>, Vec<&'static str>) {
            /// Notes when it is closed.
            struct New<'a>(&'a Steps);
            impl Drop for New<'_> {
                fn drop(&mut self) {
                    self.0.step("close");
                }
            }
            let created = create_in_order(
                NAME,
                &SERVICE,
                leaf,
                || self.step("profile").is_some(),
                |access| self.read(access),
                |expected, data_id, use_it| self.hold(expected, data_id, use_it),
                |_| {
                    self.step("create")?;
                    let found = Identity {
                        attributes: 0,
                        volume,
                        id,
                    };
                    Some((New(&self), found))
                },
                |_| self.step("check").is_some(),
            );
            (created, self.ran.into_inner())
        }

        /// As `bind_file` does.
        fn bound(self, leaf: &str, id: u64) -> (Result<(), Refusal>, Vec<&'static str>) {
            let bound = bind_in_order(
                NAME,
                &SERVICE,
                BoundFile { leaf, id },
                |access| self.read(access),
                |expected, data_id, use_it| self.hold(expected, data_id, use_it),
                |_| self.step("check").is_some(),
                |&key, written| {
                    assert_eq!((key, written), (KEY_SET_VALUE, &bound(NAME, OTHER)[..]));
                    self.step("write")
                },
                |&key| {
                    assert_eq!(key, KEY_SET_VALUE);
                    self.step("flush")
                },
            );
            (bound, self.ran.into_inner())
        }

        /// As `mark_for_reset` does, with a guard and a monitor lock that only note when
        /// they are taken and released. All but the state must be written as it was.
        fn marked(self, reset: Reset) -> (Result<(), Refusal>, Vec<&'static str>) {
            /// Notes when it is released.
            struct Guard<'a>(&'a Steps);
            impl Drop for Guard<'_> {
                fn drop(&mut self) {
                    self.0.step("release guard");
                }
            }
            let expects = |expected: ExpectedLocation| {
                let lock = expected.lock;
                let found = (lock.volume, expected.location_id, lock.parent_id);
                assert_eq!(found, (VOLUME, IDS[0], IDS[1]));
            };
            let marked = mark_in_order(
                reset,
                NAME,
                &SERVICE,
                |access| self.read(access),
                |expected| {
                    expects(expected);
                    self.take("guard").map(|()| Guard(&self))
                },
                |expected, monitor_id, rest| {
                    expects(expected);
                    assert_eq!(monitor_id, IDS[5]);
                    self.take("monitor")?;
                    let done = rest();
                    self.step("release monitor");
                    done
                },
                |expected, data_id, use_it| self.hold(expected, data_id, use_it),
                |&key, written| {
                    let (_, active) = self.values[0].as_ref().unwrap();
                    assert_eq!((key, written), (KEY_SET_VALUE, &retired(active)[..]));
                    self.step("write")
                },
                |_| self.step("flush"),
            );
            (marked, self.ran.into_inner())
        }

        /// As `check_active_file` or `check_retired_file` does, each for its `state`.
        fn checked(self, state: State, leaf: &str) -> (Result<(), Refusal>, Vec<&'static str>) {
            self.shown(state, leaf, ())
        }

        /// The same if the folder shows `contents`, as `observe_retired_file` does for a
        /// retired record.
        fn shown<R>(
            self,
            state: State,
            leaf: &str,
            contents: R,
        ) -> (Result<R, Refusal>, Vec<&'static str>) {
            let shown = check_in_order(
                state,
                NAME,
                &SERVICE,
                leaf,
                |access| self.read(access),
                |expected, data_id, use_it| self.hold(expected, data_id, use_it),
                |_, _, id| {
                    assert_eq!(id, FILE_ID);
                    self.step("check").map(|()| contents)
                },
            );
            (shown, self.ran.into_inner())
        }

        /// As `remove_retired_file` does.
        fn removed(self, leaf: &str) -> (Result<(), Refusal>, Vec<&'static str>) {
            let removed = remove_in_order(
                NAME,
                &SERVICE,
                leaf,
                |access| self.read(access),
                |expected, data_id, use_it| self.hold(expected, data_id, use_it),
                |_| self.step("flush"),
                |_, id| {
                    assert_eq!(id, FILE_ID);
                    self.step("remove").is_some()
                },
            );
            (removed, self.ran.into_inner())
        }
    }

    fn active_value() -> Value {
        (REG_BINARY, record(NAME))
    }

    fn bound_value() -> Value {
        (REG_BINARY, bound(NAME, OTHER))
    }

    fn retired_value() -> Value {
        (REG_BINARY, retired(&record(NAME)))
    }

    fn retired_bound_value() -> Value {
        (REG_BINARY, retired(&bound(NAME, OTHER)))
    }

    /// Everything `mark_for_reset` does to begin a reset, in order, and then releases.
    const BEGINNING: [&str; 7] = [
        "read",
        "guard",
        "monitor",
        "hold",
        "read to write",
        "write",
        "flush",
    ];
    const RELEASING: [&str; 3] = ["release", "release monitor", "release guard"];

    /// The first is a reader that was paused right after its first read while the
    /// record was retired.
    #[test]
    fn a_record_that_changed_before_the_lock_was_held_is_not_used() {
        let changed = |mut value: Value, index: usize| {
            value.1[index] ^= 1;
            Some(value)
        };
        let id = IDS_AT + 4 * 8;
        let refused = |ran: [&'static str; 4]| (Err(Refusal::Unavailable), ran.to_vec());
        let read = refused(["read", "hold", "read", "release"]);
        let read_to_write = refused(["read", "hold", "read to write", "release"]);
        let ran = [&BEGINNING[..5], &RELEASING].concat();
        let not_begun = (Err(Refusal::Unavailable), ran);
        let active = active_value();
        for second in [
            Some(retired_value()),
            // Bound meanwhile, even to the same file.
            Some(bound_value()),
            changed(active.clone(), id),
            Some((REG_SZ, active.1.clone())),
            None,
        ] {
            let steps = || Steps::new(active.clone(), second.clone());
            assert_eq!(steps().used(), read);
            assert_eq!(steps().marked(Reset::Begin), not_begun);
            assert_eq!(steps().bound(OTHER, FILE_ID), read_to_write);
            let ran = ["profile", "read", "hold", "read", "release"].to_vec();
            let refused = (Err(Refusal::Unavailable), ran);
            assert_eq!(steps().created(OTHER, VOLUME, FILE_ID), refused);
        }
        let renamed = bound(NAME, "other2");
        for (state, first, others) in [
            (
                State::Active,
                bound_value(),
                [
                    retired_bound_value(),
                    active_value(),
                    (REG_BINARY, renamed.clone()),
                ],
            ),
            (
                State::Retired,
                retired_bound_value(),
                [
                    bound_value(),
                    retired_value(),
                    (REG_BINARY, retired(&renamed)),
                ],
            ),
        ] {
            let others = others.map(Some).into_iter().chain([
                changed(first.clone(), id),
                // Another valid file.
                changed(first.clone(), FILE_ID_AT),
                None,
            ]);
            for second in others {
                let steps = || Steps::new(first.clone(), second.clone());
                assert_eq!(steps().checked(state, OTHER), read, "{state:?}");
                if matches!(state, State::Retired) {
                    assert_eq!(steps().marked(Reset::Confirm), read);
                    assert_eq!(steps().removed(OTHER), read);
                }
            }
        }
    }

    #[test]
    fn an_unchanged_record_is_acted_on_while_all_is_held() {
        let steps = Steps::unchanged;
        let done = |ran: &[&'static str]| (Ok(()), ran.to_vec());
        let used = done(&["read", "hold", "read", "use", "release"]);
        let begun = done(&[&BEGINNING[..], &RELEASING].concat());
        let confirmed = done(&["read", "hold", "read", "flush", "release"]);
        // With a file or without.
        for value in [active_value(), bound_value()] {
            assert_eq!(steps(value.clone()).used(), used);
            assert_eq!(steps(value).marked(Reset::Begin), begun);
        }
        for value in [retired_value(), retired_bound_value()] {
            assert_eq!(steps(value).marked(Reset::Confirm), confirmed);
        }
        let bound = [
            "read",
            "hold",
            "read to write",
            "check",
            "write",
            "flush",
            "release",
        ];
        assert_eq!(steps(active_value()).bound(OTHER, FILE_ID), done(&bound));
        let checked = done(&["read", "hold", "read", "check", "release"]);
        for (state, value) in [
            (State::Active, bound_value()),
            (State::Retired, retired_bound_value()),
        ] {
            assert_eq!(steps(value).checked(state, OTHER), checked, "{state:?}");
        }
        // Either is passed on as it was found.
        for contents in [RetiredContents::File, RetiredContents::Empty] {
            let shown = steps(retired_bound_value()).shown(State::Retired, OTHER, contents);
            assert_eq!(shown, (Ok(contents), checked.1.clone()));
        }
        let removed = done(&["read", "hold", "read", "flush", "remove", "release"]);
        assert_eq!(steps(retired_bound_value()).removed(OTHER), removed);
    }

    /// Each key is closed before anything else is done.
    #[test]
    fn a_monitor_uses_an_unchanged_active_record_once_under_its_lock() {
        let all = ["read", "close", "hold", "read", "close", "use", "release"];
        // With a file or without.
        for value in [active_value(), bound_value()] {
            let monitored = Steps::unchanged(value).monitored();
            assert_eq!(monitored, (Ok(()), all.to_vec()));
        }
    }

    /// The lock is released again, and nothing is used.
    #[test]
    fn a_monitor_stops_if_the_record_changed_before_its_lock_was_held() {
        let ran = ["read", "close", "hold", "read", "close", "release"];
        let refused = (Err(Refusal::Unavailable), ran.to_vec());
        let changed = |(kind, mut record): Value, index: usize| {
            record[index] ^= 1;
            (kind, record)
        };
        for (first, others) in [
            (active_value(), [retired_value(), bound_value()]),
            (bound_value(), [retired_bound_value(), active_value()]),
        ] {
            let same_bytes = (REG_SZ, first.1.clone());
            // Each of the six IDs, even those that a monitor does not use.
            let ids = (0..6).map(|index| changed(first.clone(), IDS_AT + index * 8));
            for second in others.into_iter().chain([same_bytes]).chain(ids) {
                let monitored = Steps::new(first.clone(), Some(second.clone())).monitored();
                assert_eq!(monitored, refused, "{second:?}");
            }
            // Gone or unreadable, so there is no second key to close.
            let ran = vec!["read", "close", "hold", "read", "release"];
            let monitored = Steps::new(first, None).monitored();
            assert_eq!(monitored, (Err(Refusal::Unavailable), ran));
        }
    }

    #[test]
    fn a_monitor_is_refused_without_a_usable_record_or_its_lock() {
        // Nothing is held for a record that is retired or malformed.
        let (kind, whole) = active_value();
        let short = whole[..whole.len() - 1].to_vec();
        let mut same_id = whole.clone();
        same_id[IDS_AT + 5 * 8..][..8].copy_from_slice(&IDS[2].to_le_bytes());
        for value in [
            retired_value(),
            retired_bound_value(),
            (REG_SZ, whole),
            (kind, short),
            (kind, same_id),
        ] {
            let refused = (Err(Refusal::Unavailable), vec!["read", "close"]);
            assert_eq!(Steps::unchanged(value.clone()).monitored(), refused);
        }
        let mut steps = Steps::unchanged(active_value());
        steps.fails = "read";
        let refused = (Err(Refusal::Unavailable), vec!["read"]);
        assert_eq!(steps.monitored(), refused);
        // Why the lock was not taken is passed on, and nothing is read again.
        for refusal in [Refusal::Busy, Refusal::Unavailable] {
            let mut steps = Steps::unchanged(active_value());
            steps.refusal = Some(refusal);
            assert_eq!(steps.monitored(), (Err(refusal), vec!["read", "close"]));
        }
    }

    /// A run that failed is neither repeated nor taken for a refusal.
    #[test]
    fn a_guarded_monitor_holds_both_until_its_run_is_over() {
        for (result, clear) in [(Ok(()), &["clear"][..]), (Err(Refusal::Busy), &[])] {
            let steps = Steps::unchanged(active_value());
            let ran = steps.guarded(|lock| {
                assert_eq!(lock, Ok(()));
                for step in ["observe", "wait"].iter().chain(clear) {
                    steps.step(step);
                }
                result
            });
            assert_eq!(ran, Ok(result));
            let holding = &["guard", "monitor", "observe", "wait"][..];
            let all = [holding, clear, &["release monitor", "release guard"]].concat();
            assert_eq!(steps.ran.into_inner(), all);
        }
    }

    #[test]
    fn a_monitor_runs_once_without_its_lock_but_never_without_its_guard() {
        for refusal in [Refusal::Busy, Refusal::Unavailable] {
            let mut steps = Steps::unchanged(active_value());
            steps.refusal = Some(refusal);
            steps.refuses = "monitor";
            let ran = steps.guarded(|lock| {
                steps.step("run");
                lock
            });
            assert_eq!(ran, Ok(Err(refusal)));
            assert_eq!(steps.ran.into_inner(), ["guard", "run", "release guard"]);
        }
        let mut steps = Steps::unchanged(active_value());
        steps.refusal = Some(Refusal::Unavailable);
        steps.refuses = "guard";
        let ran = steps.guarded(|_| steps.step("run"));
        assert_eq!(ran, Err(Refusal::Unavailable));
        assert!(steps.ran.into_inner().is_empty());
    }

    #[test]
    fn a_guarded_run_that_panics_releases_the_lock_before_the_guard() {
        let steps = Steps::unchanged(active_value());
        let run = |_| -> () {
            steps.step("run");
            resume_unwind(Box::new(()));
        };
        assert!(catch_unwind(AssertUnwindSafe(|| steps.guarded(run))).is_err());
        let all = [
            "guard",
            "monitor",
            "run",
            "release monitor",
            "release guard",
        ];
        assert_eq!(steps.ran.into_inner(), all);
    }

    /// Everything `create_inventory_file` does, in order.
    const CREATING: [&str; 8] = [
        "profile", "read", "hold", "read", "create", "check", "close", "release",
    ];

    #[test]
    fn a_new_file_is_checked_and_closed_while_all_is_held() {
        let steps = Steps::unchanged(active_value());
        let created = steps.created(OTHER, VOLUME, FILE_ID);
        assert_eq!(created, (Ok(FILE_ID), CREATING.to_vec()));
    }

    /// Nothing follows what fails but closing the file and releasing the location. A
    /// file that was created stays.
    #[test]
    fn creating_the_file_stops_at_the_first_step_that_fails() {
        let steps = || Steps::unchanged(active_value());
        let refused = |ran: &[&'static str]| (Err(Refusal::Unavailable), ran.to_vec());
        // Not even the profile is checked for a name that no file can have.
        for leaf in [
            "",
            "..",
            "data\\other",
            "data/other",
            "data:other",
            "other.",
        ] {
            let created = steps().created(leaf, VOLUME, FILE_ID);
            assert_eq!(created, refused(&[]), "{leaf}");
        }
        for (fails, ran) in [
            // Nothing is read without the right profile.
            ("profile", &CREATING[..1]),
            ("read", &CREATING[..2]),
            (
                "create",
                &["profile", "read", "hold", "read", "create", "release"],
            ),
            ("check", &CREATING),
        ] {
            let mut steps = steps();
            steps.fails = fails;
            let created = steps.created(OTHER, VOLUME, FILE_ID);
            assert_eq!(created, refused(ran), "{fails}");
        }
        // That the lock is in use is passed on.
        for refusal in [Refusal::Busy, Refusal::Unavailable] {
            let mut steps = steps();
            steps.refusal = Some(refusal);
            let created = steps.created(OTHER, VOLUME, FILE_ID);
            assert_eq!(created, (Err(refusal), CREATING[..2].to_vec()));
        }
    }

    #[test]
    fn a_new_file_on_another_volume_or_with_an_unusable_id_is_refused() {
        let created = |volume, id| {
            let steps = Steps::unchanged(active_value());
            let (created, ran) = steps.created(OTHER, volume, id);
            assert_eq!(ran.last(), Some(&"release"));
            assert!(ran.contains(&"create") && ran.contains(&"close"));
            created
        };
        assert_eq!(created(VOLUME, FILE_ID), Ok(FILE_ID));
        for volume in [0, VOLUME ^ 1, u32::MAX] {
            let refused = Err(Refusal::Unavailable);
            assert_eq!(created(volume, FILE_ID), refused, "{volume:#x}");
        }
        // Also not that of something else in the location.
        for id in IDS.into_iter().chain([0, u64::MAX]) {
            let refused = Err(Refusal::Unavailable);
            assert_eq!(created(VOLUME, id), refused, "{id:#x}");
        }
    }

    /// Nothing is held, let alone created.
    #[test]
    fn no_file_is_created_for_a_record_that_names_one_is_retired_or_malformed() {
        let malformed = (REG_BINARY, record(NAME)[..NAME_AT].to_vec());
        for value in [
            bound_value(),
            retired_value(),
            retired_bound_value(),
            malformed,
        ] {
            // Also not another one.
            for leaf in [OTHER, "new"] {
                let created = Steps::unchanged(value.clone()).created(leaf, VOLUME, FILE_ID);
                let refused = (Err(Refusal::Unavailable), CREATING[..2].to_vec());
                assert_eq!(created, refused, "{leaf}");
            }
        }
    }

    /// Whatever fails is not tried again, and nothing follows it. After a failed
    /// write or flush, the record may name the file all the same.
    #[test]
    fn binding_stops_at_the_first_step_that_fails() {
        let steps = || Steps::unchanged(active_value());
        // Nothing is even read for a name or ID that no file can have.
        for (leaf, id) in [
            ("", FILE_ID),
            ("..", FILE_ID),
            ("data\\other", FILE_ID),
            ("data:other", FILE_ID),
            (OTHER, 0),
            (OTHER, u64::MAX),
        ] {
            let refused = (Err(Refusal::Unavailable), Vec::new());
            assert_eq!(steps().bound(leaf, id), refused, "{leaf} {id:#x}");
        }
        // Nothing is held for the ID of something else in the location.
        for id in IDS {
            let refused = (Err(Refusal::Unavailable), vec!["read"]);
            assert_eq!(steps().bound(OTHER, id), refused, "{id:#x}");
        }
        // That the lock is in use is passed on.
        for refusal in [Refusal::Busy, Refusal::Unavailable] {
            let mut steps = steps();
            steps.refusal = Some(refusal);
            assert_eq!(steps.bound(OTHER, FILE_ID), (Err(refusal), vec!["read"]));
        }
        let all = ["read", "hold", "read to write", "check", "write", "flush"];
        for last in 3..all.len() {
            let mut steps = steps();
            steps.fails = all[last];
            let ran = [&all[..=last], &["release"]].concat();
            let failed = (Err(Refusal::Unavailable), ran);
            assert_eq!(steps.bound(OTHER, FILE_ID), failed, "{}", all[last]);
        }
    }

    /// Nothing is held, let alone written or flushed.
    #[test]
    fn a_record_that_names_a_file_or_is_retired_is_never_bound() {
        let refused = (Err(Refusal::Unavailable), vec!["read"]);
        for value in [bound_value(), retired_value(), retired_bound_value()] {
            // Also not to the file it already names.
            for (leaf, id) in [(OTHER, FILE_ID), (OTHER, FILE_ID ^ 1), ("new", FILE_ID)] {
                let steps = Steps::unchanged(value.clone());
                assert_eq!(steps.bound(leaf, id), refused, "{leaf} {id:#x}");
            }
        }
    }

    #[test]
    fn checking_a_file_stops_at_the_first_step_that_fails() {
        for (state, bound, unbound) in [
            (State::Active, bound_value(), active_value()),
            (State::Retired, retired_bound_value(), retired_value()),
        ] {
            let steps = || Steps::unchanged(bound.clone());
            // Nothing is even read for a name that no file can have.
            for leaf in ["", "..", "data\\other", "data:other"] {
                let refused = (Err(Refusal::Unavailable), Vec::new());
                assert_eq!(steps().checked(state, leaf), refused, "{state:?} {leaf}");
            }
            // Nothing is held for another name, or if the record names no file.
            let refused = (Err(Refusal::Unavailable), vec!["read"]);
            for leaf in ["Other", "othe", "other2", NAME] {
                assert_eq!(steps().checked(state, leaf), refused, "{state:?} {leaf}");
            }
            let checked = Steps::unchanged(unbound).checked(state, OTHER);
            assert_eq!(checked, refused, "{state:?}");
            // That the lock is in use is passed on.
            for refusal in [Refusal::Busy, Refusal::Unavailable] {
                let mut steps = steps();
                steps.refusal = Some(refusal);
                let refused = (Err(refusal), vec!["read"]);
                assert_eq!(steps.checked(state, OTHER), refused, "{state:?}");
            }
            // Anything wrong with the file, even that it is in use.
            let mut steps = steps();
            steps.fails = "check";
            let ran = vec!["read", "hold", "read", "check", "release"];
            let refused = (Err(Refusal::Unavailable), ran);
            assert_eq!(steps.checked(state, OTHER), refused, "{state:?}");
        }
    }

    #[test]
    fn observing_or_removing_a_retired_file_stops_at_the_first_step_that_fails() {
        let steps = || Steps::unchanged(retired_bound_value());
        for leaf in ["", "..", "data\\other", "data:other"] {
            let refused = (Err(Refusal::Unavailable), Vec::new());
            assert_eq!(steps().removed(leaf), refused, "{leaf}");
        }
        let refused = (Err(Refusal::Unavailable), vec!["read"]);
        for leaf in ["Other", "othe", "other2", NAME] {
            assert_eq!(steps().removed(leaf), refused, "{leaf}");
        }
        assert_eq!(Steps::unchanged(retired_value()).removed(OTHER), refused);
        for refusal in [Refusal::Busy, Refusal::Unavailable] {
            let mut steps = steps();
            steps.refusal = Some(refusal);
            assert_eq!(steps.removed(OTHER), (Err(refusal), vec!["read"]));
        }
        // Without the exact record, an empty folder is never even looked at.
        for (value, leaf, ran) in [
            (retired_bound_value(), "data:other", &[][..]),
            (retired_bound_value(), "Other", &["read"]),
            (retired_value(), OTHER, &["read"]),
            (bound_value(), OTHER, &["read"]),
        ] {
            let steps = Steps::unchanged(value);
            let shown = steps.shown(State::Retired, leaf, RetiredContents::Empty);
            assert_eq!(shown, (Err(Refusal::Unavailable), ran.to_vec()), "{leaf}");
        }
        // The file is not even looked at unless the record was flushed.
        let all = ["read", "hold", "read", "flush", "remove"];
        for last in 3..all.len() {
            let mut steps = Steps::unchanged(retired_bound_value());
            steps.fails = all[last];
            let ran = [&all[..=last], &["release"]].concat();
            let failed = (Err(Refusal::Unavailable), ran);
            assert_eq!(steps.removed(OTHER), failed, "{}", all[last]);
        }
    }

    /// Whatever is held by then is released in reverse, and nothing else follows.
    #[test]
    fn a_reset_stops_at_the_first_step_that_fails() {
        for last in 4..BEGINNING.len() {
            let mut steps = Steps::unchanged(active_value());
            steps.fails = BEGINNING[last];
            let ran = [&BEGINNING[..=last], &RELEASING].concat();
            let failed = (Err(Refusal::Unavailable), ran);
            assert_eq!(steps.marked(Reset::Begin), failed, "{}", BEGINNING[last]);
        }
        let mut steps = Steps::unchanged(retired_value());
        steps.fails = "flush";
        let ran = vec!["read", "hold", "read", "flush", "release"];
        let failed = (Err(Refusal::Unavailable), ran);
        assert_eq!(steps.marked(Reset::Confirm), failed);
        // Why something was not held is passed on, and nothing is read again.
        for refusal in [Refusal::Busy, Refusal::Unavailable] {
            for held in 0..3 {
                let mut steps = Steps::unchanged(active_value());
                steps.refusal = Some(refusal);
                steps.refuses = BEGINNING[held + 1];
                let ran = [&BEGINNING[..=held], &RELEASING[3 - held..]].concat();
                let refused = (Err(refusal), ran);
                assert_eq!(steps.marked(Reset::Begin), refused, "{held}");
            }
            let mut steps = Steps::unchanged(retired_value());
            steps.refusal = Some(refusal);
            assert_eq!(steps.marked(Reset::Confirm), (Err(refusal), vec!["read"]));
        }
    }

    /// Nothing is held, let alone written or flushed. The malformed records are
    /// otherwise retired ones, so that not only their state refuses them.
    #[test]
    fn a_record_in_another_state_or_malformed_is_refused_at_once() {
        let refused = (Err(Refusal::Unavailable), vec!["read"]);
        let steps = Steps::unchanged;
        for value in [retired_value(), retired_bound_value()] {
            assert_eq!(steps(value.clone()).used(), refused);
            assert_eq!(steps(value.clone()).marked(Reset::Begin), refused);
            assert_eq!(steps(value).checked(State::Active, OTHER), refused);
        }
        for value in [active_value(), bound_value()] {
            assert_eq!(steps(value.clone()).marked(Reset::Confirm), refused);
            let checked = steps(value.clone()).checked(State::Retired, OTHER);
            assert_eq!(checked, refused);
            assert_eq!(steps(value).removed(OTHER), refused);
        }
        let whole = retired(&record(NAME));
        let changed = |index: usize, bytes: &[u8]| {
            let mut record = whole.clone();
            record[index..][..bytes.len()].copy_from_slice(bytes);
            record
        };
        let short = whole[..NAME_AT].to_vec();
        let long = [&whole[..], &[0]].concat();
        for (label, kind, record) in [
            ("type", REG_SZ, whole.clone()),
            ("empty", REG_BINARY, Vec::new()),
            ("short", REG_BINARY, short),
            ("long", REG_BINARY, long),
            ("version", REG_BINARY, changed(3, &[BOUND])),
            ("service", REG_BINARY, changed(4, &[0])),
            ("zero ID", REG_BINARY, changed(IDS_AT, &[0; 8])),
            (
                "same ID",
                REG_BINARY,
                changed(IDS_AT, &IDS[1].to_le_bytes()),
            ),
            ("name", REG_BINARY, changed(NAME_AT, b"_")),
        ] {
            let confirmed = steps((kind, record)).marked(Reset::Confirm);
            assert_eq!(confirmed, refused, "{label}");
        }
    }

    /// A key that exists on every Windows, opened only for reading.
    fn hardware() -> Owned<HKEY> {
        let mut key = HKEY::default();
        // SAFETY: the name ends in a NUL, the output is a live local, and the
        // parent is predefined.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                w!("HARDWARE"),
                Some(REG_OPTION_OPEN_LINK.0),
                KEY_READ | KEY_WOW64_64KEY,
                &mut key,
            )
        };
        assert_eq!(status, ERROR_SUCCESS);
        // SAFETY: the successful call returned this new handle, adopted exactly
        // once.
        unsafe { Owned::new(key) }
    }

    /// Calls all twelve for real, with a key that exists on every Windows. It is
    /// volatile, so Windows would refuse to create a lasting key in it even if
    /// setup went on to try. Creating the file already ends at this process's profile,
    /// which is not that of a service, and the others at the missing key.
    #[test]
    fn an_invalid_name_or_a_missing_key_is_refused_without_changing_anything() {
        let parent = hardware();
        let missing = || open(&parent, REG_SAM_FLAGS(0)).err() == Some(ERROR_FILE_NOT_FOUND);
        assert!(missing());
        let fixture = Fixture::new("record");
        let root = fixture.parent.as_handle();
        let nested = format!("{NAME}\\{OTHER}");
        assert!(install_location(&parent, root, &nested, &SERVICE).is_none());
        let mut called = false;
        let used = with_recorded_location(&parent, root, NAME, &SERVICE, |_| called = true);
        assert_eq!(used, Err(Refusal::Unavailable));
        let used = with_recorded_monitor(&parent, root, NAME, &SERVICE, |_| called = true);
        assert_eq!(used, Err(Refusal::Unavailable));
        let used = with_guarded_monitor(&parent, root, NAME, &SERVICE, |_, _| called = true);
        assert_eq!(used, Err(Refusal::Unavailable));
        assert!(!called);
        let guard = acquire_observation_guard(&parent, root, NAME, &SERVICE);
        assert_eq!(guard.err(), Some(Refusal::Unavailable));
        for reset in [Reset::Begin, Reset::Confirm] {
            let marked = mark_for_reset(&parent, root, NAME, &SERVICE, reset);
            assert_eq!(marked, Err(Refusal::Unavailable), "{reset:?}");
        }
        let created = create_inventory_file(&parent, root, NAME, &SERVICE, OTHER);
        assert_eq!(created, Err(Refusal::Unavailable));
        let bound = bind_file(&parent, root, NAME, &SERVICE, OTHER, FILE_ID);
        assert_eq!(bound, Err(Refusal::Unavailable));
        for check in [check_active_file, check_retired_file] {
            let checked = check(&parent, root, NAME, &SERVICE, OTHER);
            assert_eq!(checked, Err(Refusal::Unavailable));
        }
        // The missing key is not taken for a missing file.
        let observed = observe_retired_file(&parent, root, NAME, &SERVICE, OTHER);
        assert_eq!(observed, Err(Refusal::Unavailable));
        let removed = remove_retired_file(&parent, root, NAME, &SERVICE, OTHER);
        assert_eq!(removed, Err(Refusal::Unavailable));
        assert!(missing());
        assert_eq!(fs::read_dir(&fixture.folder.0).unwrap().count(), 0);
        // An ordinary key has other rules.
        assert!(!matches_key(&parent, &SERVICE));
    }
}

//! Creating the empty storage location that `with_locked_location` accepts, and
//! the empty inventory file in its data folder.
//!
//! Test-only like its parent, and nothing calls it outside tests. Nothing is
//! opened if its name is taken. The location's six objects are each created with
//! their final owner and protected rules, never given them afterwards. The file,
//! which the service creates itself, instead gets the service's default owner and
//! the rules it inherits. Creating several objects is not atomic, and nothing here
//! resumes, repairs or removes what an attempt left behind.

use super::{
    COORDINATION, DATA, ExpectedLocation, INVENTORY, Role, matches, matches_monitor_lock,
    matches_owner_lock, matches_parent, with_locked_location, with_monitor_lock,
};
use crate::{
    candidates::MARKED,
    inspect,
    native::{self, Exposure},
    owner_lock::{self, ExpectedLock},
    permissions,
};
use std::{
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    ptr,
};
use windows::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem::{
            FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN_NO_RECALL,
            FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NTCREATEFILE_CREATE_OPTIONS,
            NtCreateFile,
        },
    },
    Win32::{
        Foundation::{
            HANDLE, HLOCAL, NTSTATUS, OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE,
            STATUS_INVALID_HANDLE, STATUS_INVALID_SECURITY_DESCR, STATUS_OBJECT_NAME_INVALID,
            STATUS_SUCCESS, STATUS_UNSUCCESSFUL, UNICODE_STRING,
        },
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            PSECURITY_DESCRIPTOR,
        },
        Storage::FileSystem::{
            FILE_ACCESS_RIGHTS, FILE_ADD_FILE, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAGS_AND_ATTRIBUTES,
            FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_MODE, FILE_SHARE_READ,
            FILE_SHARE_WRITE, FILE_TRAVERSE, READ_CONTROL, SYNCHRONIZE,
        },
        System::IO::IO_STATUS_BLOCK,
    },
    core::{HSTRING, Owned, PWSTR},
};

/// What `NtCreateFile` reports for a new file or folder, from `winternl.h`.
const FILE_CREATED: usize = 2;

/// The objects of a new storage location, as the handles that created them told.
#[derive(Clone, Copy, Debug)]
pub struct NewLocation {
    /// What `with_locked_location` expects.
    pub expected: ExpectedLocation,
    /// The file ID of the data folder, high part first.
    pub data_id: u64,
    /// The file ID of the monitor lock's file, high part first.
    pub monitor_id: u64,
}

/// Tries once to create the storage location `name` directly in `root` for the
/// service with SID `S-1-5-80-` and then `service`: the top folder, the locks'
/// folder with the empty files of the owner lock and the monitor lock, and the data
/// folder's parent and empty data folder. Returns which objects these are, but only if
/// all six were newly created and then passed the checks of `with_locked_location`,
/// `hold_data` and `with_monitor_lock`. The two locks are taken for that one after the
/// other. Nothing is held once this returns.
///
/// The caller must be a trusted, elevated installer that has reserved `name`,
/// with the service stopped, no monitor running and nothing else privileged changing
/// or using the location. It must supply `root` as `with_locked_location` requires, and
/// the service's actual SID. Of all that, only that `root` is a plain folder on a local
/// NTFS disk and that `name` is a single valid one are checked. That `name` is free does
/// not show that nothing was ever installed.
///
/// `None` gives no reason and can leave a protected location behind, in part or,
/// if only the final checks fail, complete. It must never lead to adopting,
/// repairing or deleting what is there, or to trying the same name again.
///
/// The owner and rules are checked, but not the group, any audit rules or an
/// integrity label. The result describes what was seen at that moment. It is not
/// recorded here, which only `install_location` does. What was created may not
/// survive a power loss, and the result is no permission to write. The calls to
/// Windows can block.
pub fn create_location(
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
) -> Option<NewLocation> {
    let created = create_all(root, name, service)?;
    let NewLocation {
        expected,
        data_id,
        monitor_id,
    } = created;
    // Opens all six again by name, now that the handles that made them are
    // closed. Only the IDs read through those handles are accepted.
    let data = with_locked_location(root, name, expected, service, |location| {
        location.hold_data(DATA, data_id).is_some()
    });
    if data != Ok(true) {
        return None;
    }
    with_monitor_lock(root, name, expected, monitor_id, service, |_| ()).ok()?;
    Some(created)
}

/// Creates all six objects, each in its held parent, stopping at the first that
/// fails. Every handle is closed before this returns.
fn create_all(root: BorrowedHandle<'_>, name: &str, service: &[u32; 5]) -> Option<NewLocation> {
    let _exposed = Exposure::new()?;
    if !permissions::local_disk(root) || !native::ntfs(root) {
        return None;
    }
    let found = native::identity(root).ok()?;
    if !super::plain_folder(found.attributes) {
        return None;
    }
    let volume = found.volume;
    let add = |new, parent: &OwnedHandle, name| {
        create_checked(new, parent.as_handle(), name, volume, service)
    };
    let (top, location_id) = create_checked(New::Parent, root, name, volume, service)?;
    let (coordination, parent_id) = add(New::LockFolder, &top, COORDINATION)?;
    let (_owner, file_id) = add(New::OwnerLock, &coordination, owner_lock::NAME)?;
    let (_monitor, monitor_id) = add(New::MonitorLock, &coordination, owner_lock::MONITOR_NAME)?;
    let (inventory, inventory_id) = add(New::Parent, &top, INVENTORY)?;
    let (_data, data_id) = add(New::Data, &inventory, DATA)?;
    let expected = ExpectedLocation {
        location_id,
        lock: ExpectedLock {
            volume,
            parent_id,
            file_id,
        },
        inventory_id,
    };
    Some(NewLocation {
        expected,
        data_id,
        monitor_id,
    })
}

/// Creates `name` in `parent` and returns it with its file ID, if it is on
/// `volume` and has the owner and rules required of `new`. If not, it stays.
fn create_checked(
    new: New,
    parent: BorrowedHandle<'_>,
    name: &str,
    volume: u32,
    service: &[u32; 5],
) -> Option<(OwnedHandle, u64)> {
    let object = create(new, parent, name, service).ok()?;
    let handle = object.as_handle();
    let found = native::identity(handle).ok()?;
    let id = found.id;
    let plain_file = || {
        found.attributes & (FILE_ATTRIBUTE_DIRECTORY.0 | MARKED) == 0
            && found.volume == volume
            && ![0, u64::MAX].contains(&id)
    };
    let matched = match new {
        New::Parent => matches_parent(Role::DataParent, handle, volume, id, service),
        New::LockFolder => matches_parent(Role::LockFolder, handle, volume, id, service),
        New::OwnerLock => plain_file() && matches_owner_lock(handle, service),
        New::MonitorLock => plain_file() && matches_monitor_lock(handle),
        New::Data => matches(handle, volume, id, service),
    };
    matched.then_some((object, id))
}

/// What is created. Decides its type, its rules and how its handle is opened.
#[derive(Clone, Copy, Debug)]
enum New {
    /// The top folder or the data folder's parent, which have the same rules.
    Parent,
    /// The folder that holds both lock files.
    LockFolder,
    /// The owner lock's file.
    OwnerLock,
    /// The monitor lock's file.
    MonitorLock,
    /// The data folder.
    Data,
}

impl New {
    /// The owner, Administrators, and the protected rules that the checks in the
    /// parent module require, as text that `service` only adds numbers to. The
    /// monitor lock's rules do not name the service.
    fn rules(self, service: &[u32; 5]) -> String {
        let [a, b, c, d, e] = service;
        let sid = format!("S-1-5-80-{a}-{b}-{c}-{d}-{e}");
        match self {
            New::Parent => {
                format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a0;;;{sid})")
            }
            New::LockFolder => format!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120080;;;{sid})"),
            New::OwnerLock => format!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120081;;;{sid})"),
            New::MonitorLock => "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)".to_string(),
            New::Data => format!(
                "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x120082;;;{sid})\
                 (A;OIIO;0x13019f;;;{sid})(A;OIIO;0x100000;;;OW)"
            ),
        }
    }
}

/// The security descriptor that the SDDL text `rules` describes, freed when
/// dropped.
pub fn descriptor(rules: &str) -> Option<Owned<HLOCAL>> {
    let rules = HSTRING::from(rules);
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: the text ends in a NUL and outlives the call, and the output is a
    // live local.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &rules,
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    }
    .ok()?;
    // SAFETY: the successful call allocated this for the caller to free with
    // `LocalFree`, and it is adopted exactly once.
    Some(unsafe { Owned::new(HLOCAL(descriptor.0)) })
}

/// Creates `name` in `parent`, a synchronous handle to a plain folder. Returns the
/// failing status otherwise. If the name is taken that is
/// `STATUS_OBJECT_NAME_COLLISION`, or `STATUS_FILE_IS_A_DIRECTORY` for a lock file
/// where a folder is. Nothing existing is ever opened. What was created is not
/// checked.
fn create(
    new: New,
    parent: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
) -> Result<OwnedHandle, NTSTATUS> {
    // Each asks for a right that makes sharing apply to it, so that a folder
    // stays under its name while open.
    let right = match new {
        New::Parent | New::LockFolder => FILE_TRAVERSE,
        New::OwnerLock | New::MonitorLock => FILE_READ_DATA,
        New::Data => FILE_ADD_FILE,
    };
    let (share, options) = match new {
        New::OwnerLock | New::MonitorLock => (
            FILE_SHARE_MODE(0),
            FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT,
        ),
        New::Parent | New::LockFolder | New::Data => {
            (FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_DIRECTORY_FILE)
        }
    };
    let descriptor = descriptor(&new.rules(service)).ok_or(STATUS_INVALID_SECURITY_DESCR)?;
    create_new(parent, name, Some(&descriptor), right, share, options)
}

/// Creates the empty file `name` in `folder`, a synchronous handle to a plain
/// folder, and returns it. Windows gives it this process's default owner and the
/// rules it inherits from `folder`. Returns the failing status otherwise, as
/// `create` does for a lock file. Nothing existing is ever opened. What was created
/// is not checked, and stays even if it cannot be used.
///
/// The handle shares the file's data with no one and can neither write nor delete
/// it. The caller must keep cloud placeholders exposed from before this call until
/// it has checked the file.
pub fn create_file(folder: BorrowedHandle<'_>, name: &str) -> Result<OwnedHandle, NTSTATUS> {
    create_new(
        folder,
        name,
        None,
        // Makes sharing apply. No data is read.
        FILE_READ_DATA,
        FILE_SHARE_MODE(0),
        FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT | FILE_OPEN_NO_RECALL,
    )
}

/// Creates `name` in `parent` for `create` and `create_file`, with the owner and
/// rules in `descriptor`. If there is none, Windows chooses them. The handle is
/// synchronous and may read attributes and permissions besides `right`.
fn create_new(
    parent: BorrowedHandle<'_>,
    name: &str,
    descriptor: Option<&Owned<HLOCAL>>,
    right: FILE_ACCESS_RIGHTS,
    share: FILE_SHARE_MODE,
    options: NTCREATEFILE_CREATE_OPTIONS,
) -> Result<OwnedHandle, NTSTATUS> {
    // Windows would also accept a path to something further inside.
    if !inspect::valid_name(name) {
        return Err(STATUS_OBJECT_NAME_INVALID);
    }
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let bytes = u16::try_from(units.len() * 2).map_err(|_| STATUS_OBJECT_NAME_INVALID)?;
    let unicode = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: PWSTR(units.as_mut_ptr()),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: HANDLE(parent.as_raw_handle()),
        ObjectName: &unicode,
        Attributes: OBJ_DONT_REPARSE | OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: descriptor.map_or(ptr::null(), |descriptor| descriptor.0.cast()),
        ..Default::default()
    };
    let mut handle = HANDLE::default();
    let mut io_status = IO_STATUS_BLOCK::default();
    // SAFETY: the name, any descriptor and the attributes outlive the call, which
    // is synchronous, lengths are in bytes, the outputs are live locals, and the
    // parent handle is borrowed open.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            SYNCHRONIZE | READ_CONTROL | FILE_READ_ATTRIBUTES | right,
            &attributes,
            &mut io_status,
            None,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            share,
            FILE_CREATE,
            options | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
    };
    // On any other status the output is not owned here.
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    if handle.is_invalid() {
        return Err(STATUS_INVALID_HANDLE);
    }
    // SAFETY: the successful call returned this new handle, adopted exactly once.
    let object = unsafe { OwnedHandle::from_raw_handle(handle.0) };
    if io_status.Information != FILE_CREATED {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(object)
}

/// Only names that are taken or invalid are tried for a location: with enough
/// rights, as in CI, any other would really be created. An inventory file is really
/// created, but only in a test's own folder.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        native::{Identity, Open},
        writer_directory::{
            fits, monitor_fits, read_descriptor, role_fits,
            tests::{Fixture, NAME, OTHER, SERVICE, converted},
        },
    };
    use std::fs::{self, File};
    use windows::Win32::Foundation::{
        ERROR_SHARING_VIOLATION, STATUS_FILE_IS_A_DIRECTORY, STATUS_OBJECT_NAME_COLLISION,
    };

    const ALL: [New; 5] = [
        New::Parent,
        New::LockFolder,
        New::OwnerLock,
        New::MonitorLock,
        New::Data,
    ];

    /// The descriptor for `new` laid out as Windows reports that of an open
    /// folder or file, owner first, and its size in bytes.
    fn reported(new: New, service: &[u32; 5]) -> (Vec<u32>, u32) {
        let (control, owner, dacl) = converted(&new.rules(service));
        let units = [&[control, 20, 0, 0, 36], &owner[..], &dacl].concat();
        let bytes = units.len() * 4;
        (units, bytes as u32)
    }

    #[test]
    fn everything_is_created_with_the_owner_and_rules_that_are_checked() {
        for service in [SERVICE, [0, u32::MAX, 1, u32::MAX - 1, 2], [u32::MAX; 5]] {
            for new in ALL {
                let (units, bytes) = reported(new, &service);
                let role = |role| role_fits(role, bytes, units[..].try_into().unwrap(), &service);
                let accepted = match new {
                    New::Parent => role(Role::DataParent),
                    New::LockFolder => role(Role::LockFolder),
                    New::OwnerLock => role(Role::LockFile),
                    New::MonitorLock => monitor_fits(bytes, units[..].try_into().unwrap()),
                    New::Data => {
                        let folder = FILE_ATTRIBUTE_DIRECTORY.0;
                        fits(folder, bytes, units[..].try_into().unwrap(), &service)
                    }
                };
                assert!(accepted, "{new:?} {service:?}");
            }
        }
    }

    /// The identity, owner and rules of whatever has the fixture's usual name.
    fn state(fixture: &Fixture) -> (Identity, ([u32; 256], u32)) {
        let parent = Some(fixture.parent.as_handle());
        let found = native::open(parent, NAME, Open::FolderAndPermissions).unwrap();
        let handle = found.as_handle();
        (
            native::identity(handle).unwrap(),
            read_descriptor(handle).unwrap(),
        )
    }

    /// Tries to create each object as `name`, then an inventory file, which must be
    /// refused as a lock file is, and a whole location. Returns why the objects were
    /// refused.
    fn refusals(fixture: &Fixture, name: &str) -> [Option<NTSTATUS>; 5] {
        let parent = fixture.parent.as_handle();
        let refused = ALL.map(|new| create(new, parent, name, &SERVICE).err());
        assert_eq!(create_file(parent, name).err(), refused[2], "{name}");
        assert!(create_location(parent, name, &SERVICE).is_none(), "{name}");
        refused
    }

    #[test]
    fn an_existing_folder_or_file_is_refused_and_left_as_it_was() {
        for folder in [true, false] {
            let fixture = Fixture::new(if folder { "taken" } else { "taken-file" });
            // Where the contents to keep are.
            let kept = if folder {
                fixture.create();
                fixture.path(NAME).join(OTHER)
            } else {
                fixture.path(NAME)
            };
            fs::write(&kept, b"kept").unwrap();
            let before = state(&fixture);
            let taken = ALL.map(|new| match new {
                New::OwnerLock | New::MonitorLock if folder => Some(STATUS_FILE_IS_A_DIRECTORY),
                _ => Some(STATUS_OBJECT_NAME_COLLISION),
            });
            assert_eq!(refusals(&fixture, NAME), taken, "folder: {folder}");
            // Nor under a name that differs only in case.
            let upper = NAME.to_uppercase();
            assert_eq!(refusals(&fixture, &upper), taken, "folder: {folder}");
            assert_eq!(state(&fixture), before, "folder: {folder}");
            assert_eq!(fs::read(&kept).unwrap(), b"kept");
            if folder {
                assert_eq!(fs::read_dir(fixture.path(NAME)).unwrap().count(), 1);
            }
            assert_eq!(fs::read_dir(&fixture.folder.0).unwrap().count(), 1);
            // Nothing was kept open.
            assert!(fixture.renames(), "folder: {folder}");
        }
    }

    /// The ID read from the handle that created the file is that of the file which
    /// then has the name. Unlike a location's objects, it is owned and set up as any
    /// other new file there.
    #[test]
    fn a_new_inventory_file_is_empty_unshared_and_known_by_its_first_handle() {
        let fixture = Fixture::new("inventory-file");
        let file = create_file(fixture.parent.as_handle(), NAME).unwrap();
        let created = native::identity(file.as_handle()).unwrap();
        let refused = File::open(fixture.path(NAME)).unwrap_err().raw_os_error();
        assert_eq!(refused, Some(ERROR_SHARING_VIOLATION.0 as i32));
        assert!(!fixture.renames());
        drop(file);
        assert!(fixture.renames());
        let (found, rules) = state(&fixture);
        assert_eq!(found, created);
        assert_eq!(fs::read(fixture.path(NAME)).unwrap(), b"");
        fs::rename(fixture.path(NAME), fixture.path(OTHER)).unwrap();
        fs::write(fixture.path(NAME), b"").unwrap();
        let (ordinary, ordinary_rules) = state(&fixture);
        assert_ne!(ordinary.id, created.id);
        assert_eq!(rules, ordinary_rules);
    }

    /// Windows would find the first of these taken, so the status shows that the
    /// name was refused before it was asked.
    #[test]
    fn a_name_inside_another_folder_is_refused_before_anything_is_created() {
        let fixture = Fixture::new("nested");
        fixture.create();
        fs::create_dir(fixture.path(NAME).join(OTHER)).unwrap();
        for inside in [OTHER, NAME] {
            let nested = format!("{NAME}\\{inside}");
            let invalid = [Some(STATUS_OBJECT_NAME_INVALID); 5];
            assert_eq!(refusals(&fixture, &nested), invalid, "{nested}");
        }
        assert_eq!(fs::read_dir(fixture.path(NAME)).unwrap().count(), 1);
        assert_eq!(fs::read_dir(&fixture.folder.0).unwrap().count(), 1);
        assert!(fixture.renames());
    }
}

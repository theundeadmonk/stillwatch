//! Recording a new storage location in the registry, so that a later process
//! start can find the same five objects again without being told their IDs.
//!
//! Test-only like its parent, and nothing calls it outside tests. The record is
//! the one value of one protected key that the service can only read. That the
//! key exists marks an attempt at setup, and it stays empty until everything else
//! has succeeded. The registry and the disk are not changed together, and nothing
//! here retries, resumes, repairs or removes what an attempt left behind.
//!
//! A record is trusted for where it is and for its key's owner and rules. It does
//! not show who made it, that it is recent, or that an ID was not reused. It is
//! no permission to write or to enable the service. Another process can see it
//! once it is written, but nothing is promised after a power loss.

use super::{
    DATA, ExpectedLocation, HeldDirectory, NT, ONE_PART, ROLE_BYTES, ROLE_UNITS, SIX_PARTS,
    TWO_PARTS, each_once, setup, with_locked_location,
};
use crate::{
    inspect,
    owner_lock::{ExpectedLock, Refusal},
};
use std::os::windows::io::BorrowedHandle;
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
            REG_OPTION_OPEN_LINK, REG_SAM_FLAGS, REG_VALUE_TYPE, RegCreateKeyExW,
            RegGetKeySecurity, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
        },
    },
    core::{Owned, PCWSTR, w},
};

/// The key in the caller's parent key, and its only value.
const KEY: PCWSTR = w!("Binding");
const VALUE: PCWSTR = w!("Record");

/// What a record starts with, the last byte being its version.
const MAGIC: [u8; 4] = *b"SWR\x01";
/// Where the volume, the file IDs and the name start. The service comes first.
const VOLUME_AT: usize = 24;
const IDS_AT: usize = 28;
const NAME_AT: usize = 68;
/// Bytes in the longest record. A UTF-16 unit takes at most three in UTF-8.
const MAX_BYTES: usize = NAME_AT + 3 * inspect::MAX_NAME_UNITS;

/// Tries once to create the storage location `name` in `root` for `service`, as
/// `create_location` does and with the same demands, and to record it in a new
/// key in `parent`. The key is created first and must not exist, even empty.
///
/// The caller must be a trusted, elevated installer that knows this to be the
/// first installation, which a missing key does not show. It must be the only one
/// running, with the service stopped. `parent` must be an open key meant for this
/// alone, not volatile, in the 64-bit view of the local machine's registry. The
/// caller must have checked that it and the keys above it are protected, and not
/// links, virtualized or mapped elsewhere: Windows would follow a link here. None
/// of that is checked.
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
    create: impl FnOnce() -> Option<(ExpectedLocation, u64)>,
    write: impl FnOnce(&K, &[u8]) -> Option<()>,
) -> Option<()> {
    if !inspect::valid_name(name) {
        return None;
    }
    let key = reserve()?;
    let (expected, data_id) = create()?;
    write(&key, &encode(name, service, expected, data_id)?)
}

/// Tries once to hold the storage location `name` in `root` that was recorded in
/// `parent` for `service`, and its data folder, then calls `use_it` with that
/// folder and returns its result. Everything is released before this returns.
///
/// `name` and `service` must come from a trusted source other than the record,
/// which must agree with both. `parent` must be the key that `install_location`
/// was given, or one opened again with the same demands, which are not checked
/// here either. `root` must be as `with_locked_location` requires, and what that
/// says about its limits and about `use_it` applies here too.
///
/// `Busy` comes only from opening the lock file. `Unavailable` is anything else,
/// including a missing, unreadable or unexpected key or record. Neither may lead
/// to repairing anything or using another location. Success does not show that
/// setup finished. The calls to Windows can block.
pub fn with_recorded_location<R>(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    use_it: impl FnOnce(&HeldDirectory<'_>) -> R,
) -> Result<R, Refusal> {
    let (expected, data_id) = read(parent, name, service).ok_or(Refusal::Unavailable)?;
    with_locked_location(root, name, expected, service, |location| {
        let data = location.hold_data(DATA, data_id)?;
        Some(use_it(&data))
    })?
    .ok_or(Refusal::Unavailable)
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

/// Opens the key in `parent` to read its value, owner and rules. If it is a link,
/// that itself is opened.
fn open(parent: &Owned<HKEY>) -> Result<Owned<HKEY>, WIN32_ERROR> {
    let access = KEY_QUERY_VALUE | REG_SAM_FLAGS(READ_CONTROL.0) | KEY_WOW64_64KEY;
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

/// Reads what was recorded in `parent` for `name` and `service`, if the key and
/// the record are as expected. The key is closed again.
fn read(parent: &Owned<HKEY>, name: &str, service: &[u32; 5]) -> Option<(ExpectedLocation, u64)> {
    let key = open(parent).ok()?;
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
    decode(kind, record.get(..bytes as usize)?, name, service)
}

/// The record of a location, all numbers little-endian: `MAGIC`, the service, the
/// volume, the file IDs of the top folder, the lock's folder, the lock file, the
/// data folder's parent and the data folder, then the location's name in UTF-8.
/// `None` if the name is invalid or the IDs are unusable or not all different.
fn encode(
    name: &str,
    service: &[u32; 5],
    expected: ExpectedLocation,
    data_id: u64,
) -> Option<Vec<u8>> {
    let ExpectedLocation {
        location_id,
        lock,
        inventory_id,
    } = expected;
    let ids = [
        location_id,
        lock.parent_id,
        lock.file_id,
        inventory_id,
        data_id,
    ];
    let usable = |(index, id)| ![0, u64::MAX].contains(id) && !ids[..index].contains(id);
    if !inspect::valid_name(name) || !ids.iter().enumerate().all(usable) {
        return None;
    }
    let mut record = MAGIC.to_vec();
    record.extend(service.iter().flat_map(|part| part.to_le_bytes()));
    record.extend(lock.volume.to_le_bytes());
    record.extend(ids.iter().flat_map(|id| id.to_le_bytes()));
    record.extend(name.as_bytes());
    Some(record)
}

/// What a value of type `kind` records, if it is exactly what `encode` returns
/// for `name`, `service` and some volume and IDs.
fn decode(
    kind: REG_VALUE_TYPE,
    record: &[u8],
    name: &str,
    service: &[u32; 5],
) -> Option<(ExpectedLocation, u64)> {
    if kind != REG_BINARY {
        return None;
    }
    let volume = u32::from_le_bytes(record.get(VOLUME_AT..IDS_AT)?.try_into().ok()?);
    let ids: [[u8; 8]; 5] = record.get(IDS_AT..NAME_AT)?.as_chunks().0.try_into().ok()?;
    let [location_id, parent_id, file_id, inventory_id, data_id] = ids.map(u64::from_le_bytes);
    let expected = ExpectedLocation {
        location_id,
        lock: ExpectedLock {
            volume,
            parent_id,
            file_id,
        },
        inventory_id,
    };
    // Checks all the rest, including the length.
    (encode(name, service, expected, data_id)? == record).then_some((expected, data_id))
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
        install_location,
        tests::{Fixture, NAME, OTHER, allow, converted, service_sid, sid},
        with_recorded_location,
    };
    use std::{cell::RefCell, fs, os::windows::io::AsHandle};
    use windows::Win32::{
        Foundation::ERROR_FILE_NOT_FOUND,
        System::Registry::{
            HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, REG_NONE, REG_QWORD, REG_SZ,
        },
    };

    /// What `record` holds: the bytes 1 to 64 in order.
    const SERVICE: [u32; 5] = [
        0x0403_0201,
        0x0807_0605,
        0x0C0B_0A09,
        0x100F_0E0D,
        0x1413_1211,
    ];
    const VOLUME: u32 = 0x1817_1615;
    const IDS: [u64; 5] = [
        0x201F_1E1D_1C1B_1A19,
        0x2827_2625_2423_2221,
        0x302F_2E2D_2C2B_2A29,
        0x3837_3635_3433_3231,
        0x403F_3E3D_3C3B_3A39,
    ];

    /// The record of `name`, written without `encode`.
    fn record(name: &str) -> Vec<u8> {
        let numbers: Vec<u8> = (1..=64).collect();
        [b"SWR\x01", &numbers[..], name.as_bytes()].concat()
    }

    /// What `create_location` returns for these, in the order recorded.
    fn location(volume: u32, ids: [u64; 5]) -> (ExpectedLocation, u64) {
        let [location_id, parent_id, file_id, inventory_id, data_id] = ids;
        let expected = ExpectedLocation {
            location_id,
            lock: ExpectedLock {
                volume,
                parent_id,
                file_id,
            },
            inventory_id,
        };
        (expected, data_id)
    }

    fn encoded(name: &str, volume: u32, ids: [u64; 5]) -> Option<Vec<u8>> {
        let (expected, data_id) = location(volume, ids);
        encode(name, &SERVICE, expected, data_id)
    }

    /// The volume and IDs read from `record`.
    fn decoded(record: &[u8], name: &str) -> Option<(u32, [u64; 5])> {
        let (expected, data_id) = decode(REG_BINARY, record, name, &SERVICE)?;
        let lock = expected.lock;
        let ids = [
            expected.location_id,
            lock.parent_id,
            lock.file_id,
            expected.inventory_id,
            data_id,
        ];
        Some((lock.volume, ids))
    }

    #[test]
    fn a_record_has_one_exact_form() {
        let longest = "\u{754C}".repeat(inspect::MAX_NAME_UNITS);
        assert_eq!(record(&longest).len(), MAX_BYTES);
        for name in [NAME, "Stillwatch Daten \u{E4}\u{1F512}", &longest] {
            assert_eq!(encoded(name, VOLUME, IDS), Some(record(name)));
            assert_eq!(decoded(&record(name), name), Some((VOLUME, IDS)));
        }
        // Any volume is possible.
        for volume in [0, u32::MAX] {
            let record = encoded(NAME, volume, IDS).unwrap();
            assert_eq!(decoded(&record, NAME), Some((volume, IDS)));
        }
    }

    /// The volume and IDs can only be told from others by looking for them, so
    /// those changed are read as changed. Anything else is refused.
    #[test]
    fn every_bit_of_a_record_counts() {
        let record = record(NAME);
        for bit in 0..record.len() * 8 {
            let mut changed = record.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            let found = decoded(&changed, NAME);
            assert_ne!(found, Some((VOLUME, IDS)), "bit {bit}");
            assert_eq!(found.is_some(), (24..68).contains(&(bit / 8)), "bit {bit}");
        }
    }

    #[test]
    fn a_record_of_another_length_or_type_is_refused() {
        let record = record(NAME);
        for length in 0..record.len() {
            assert_eq!(decoded(&record[..length], NAME), None, "{length} bytes");
        }
        for trailing in [0, b'a'] {
            let longer = [&record[..], &[trailing]].concat();
            assert_eq!(decoded(&longer, NAME), None);
        }
        for kind in [REG_NONE, REG_SZ, REG_QWORD] {
            assert!(decode(kind, &record, NAME, &SERVICE).is_none(), "{kind:?}");
        }
    }

    #[test]
    fn a_record_for_another_service_or_name_is_refused() {
        for part in 0..5 {
            let mut other = SERVICE;
            other[part] ^= 1 << 31;
            let found = decode(REG_BINARY, &record(NAME), NAME, &other);
            assert!(found.is_none(), "part {part}");
        }
        for other in ["DATA", "dat", "data2", OTHER] {
            assert_eq!(decoded(&record(NAME), other), None, "{other}");
        }
        // Not even if the record agrees.
        let long = "n".repeat(inspect::MAX_NAME_UNITS + 1);
        for invalid in ["", "data\\other", "data.", &long] {
            assert_eq!(encoded(invalid, VOLUME, IDS), None, "{invalid}");
            assert_eq!(decoded(&record(invalid), invalid), None, "{invalid}");
        }
    }

    #[test]
    fn unusable_or_repeated_ids_are_neither_recorded_nor_read() {
        for index in 0..5 {
            let others = (0..5).filter(|&other| other != index);
            for id in others.map(|other| IDS[other]).chain([0, u64::MAX]) {
                let mut ids = IDS;
                ids[index] = id;
                assert_eq!(encoded(NAME, VOLUME, ids), None, "{index} {id:#x}");
                let mut record = record(NAME);
                record[28 + index * 8..][..8].copy_from_slice(&id.to_le_bytes());
                assert_eq!(decoded(&record, NAME), None, "{index} {id:#x}");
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
    fn steps(name: &str, ids: [u64; 5], fails: usize) -> (Option<()>, Vec<&'static str>) {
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
        let repeated = [IDS[0]; 5];
        assert_eq!(steps(NAME, repeated, 3), (None, all[..2].to_vec()));
        // Nothing at all is done for an invalid name.
        assert_eq!(steps("data\\other", IDS, 3), (None, Vec::new()));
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

    /// Calls both for real, with a key that exists on every Windows. It is
    /// volatile, so Windows would refuse to create a lasting key in it even if
    /// setup went on to try.
    #[test]
    fn an_invalid_name_or_a_missing_key_is_refused_without_changing_anything() {
        let parent = hardware();
        let missing = || open(&parent).err() == Some(ERROR_FILE_NOT_FOUND);
        assert!(missing());
        let fixture = Fixture::new("record");
        let root = fixture.parent.as_handle();
        let nested = format!("{NAME}\\{OTHER}");
        assert!(install_location(&parent, root, &nested, &SERVICE).is_none());
        let mut called = false;
        let used = with_recorded_location(&parent, root, NAME, &SERVICE, |_| called = true);
        assert_eq!(used, Err(Refusal::Unavailable));
        assert!(!called);
        assert!(missing());
        assert_eq!(fs::read_dir(&fixture.folder.0).unwrap().count(), 0);
        // An ordinary key has other rules.
        assert!(!matches_key(&parent, &SERVICE));
    }
}

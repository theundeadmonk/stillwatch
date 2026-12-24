//! Checking that this process's token has the one profile proposed for a
//! future inventory writer: LocalService, write-restricted to one service that
//! is also the default owner of what it creates.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`, and
//! no service exists yet.
//!
//! A match describes the sampled token and nothing else. It is no permission
//! and does not show that the service manager started this process, that no
//! other process has the same token, that its files are protected or who owns
//! them, or how Windows enforces the restriction. The accepted layout is the
//! one measured on Windows, so others may be refused. No reason is given for a
//! refusal, and nothing read is kept.

use super::package_scope::{
    User, current_process_token, current_thread_token, no_thread_token, read_user, whole_sid,
};
use std::mem::offset_of;
use windows::{
    Win32::{
        Foundation::{HANDLE, LUID},
        Security::{
            GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_CHANGE_NOTIFY_NAME,
            SE_PRIVILEGE_ENABLED, SE_PRIVILEGE_REMOVED, SID_AND_ATTRIBUTES, TOKEN_GROUPS,
            TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_PRIVILEGES, TokenGroups, TokenOwner,
            TokenPrivileges, TokenRestrictedSids,
        },
    },
    core::{PCWSTR, Result},
};

/// Most bytes accepted for one answer. The measured ones need under 1 KiB.
const LIMIT: usize = 8 * 1024;
/// Bytes in the 32-bit units that every answer is read as.
const UNIT: usize = size_of::<u32>();
/// Units before the owner's SID, which are its address.
const OWNER: usize = size_of::<TOKEN_OWNER>() / UNIT;
/// Units before the first group, all that an empty list has.
const GROUPS: usize = offset_of!(TOKEN_GROUPS, Groups) / UNIT;
/// Units in one group: its SID's address in two, its attributes and padding.
const GROUP: usize = size_of::<SID_AND_ATTRIBUTES>() / UNIT;
/// Units in one privilege: its LUID in two, low part first, and its attributes.
const PRIVILEGE: usize = size_of::<LUID_AND_ATTRIBUTES>() / UNIT;

const _: () = assert!(
    OWNER == 2
        && GROUPS == 2
        && GROUP == 4
        && offset_of!(SID_AND_ATTRIBUTES, Attributes) == 2 * UNIT
        && offset_of!(TOKEN_PRIVILEGES, Privileges) == UNIT
        && PRIVILEGE == 3
        && offset_of!(LUID_AND_ATTRIBUTES, Attributes) == 2 * UNIT
        && align_of::<Answer>() >= align_of::<TOKEN_OWNER>()
        && align_of::<Answer>() >= align_of::<TOKEN_GROUPS>()
        && size_of::<Answer>() == LIMIT
);

/// `SE_GROUP_ENABLED` and `SE_GROUP_USE_FOR_DENY_ONLY`, whose crate feature
/// nothing else needs.
const ENABLED: u32 = 0x4;
const DENY_ONLY: u32 = 0x10;

/// Whether this process's token is LocalService, write-restricted to the
/// service with SID `S-1-5-80-` and then `service`, has that same SID as its
/// default owner, and has no privilege but `SeChangeNotifyPrivilege`.
///
/// Windows starts such a service with LocalService as the default owner, so it
/// is refused until its own trusted startup has changed that. This only reads
/// the token and never makes the change. A default owner says nothing about
/// existing files or ones created with an explicit owner.
///
/// `service` must come from a source that this process, its account and its
/// data cannot influence. The thread is checked for impersonation on entry and
/// again before a match is returned. Two samples cannot show that nothing
/// changed in between, so the caller must not change the thread's identity
/// during the call or use the answer after doing so.
pub fn matches(service: &[u32; 5]) -> bool {
    unimpersonated(current_thread_token, || sample(service) == Some(true))
}

/// Whether `check` holds with no thread token before or after it.
fn unimpersonated<T>(thread: impl Fn() -> Result<T>, check: impl FnOnce() -> bool) -> bool {
    no_thread_token(thread()) && check() && no_thread_token(thread())
}

/// Reads and judges this process's primary token. `None` if a read failed or
/// was not understood.
fn sample(service: &[u32; 5]) -> Option<bool> {
    let token = current_process_token().ok()?;
    let mut user = User::new();
    let [mut normal, mut restricting, mut held] = [const { Answer::new() }; 3];
    // Only a yes or no is kept, so the first list can reuse the storage.
    // SAFETY: the token is open with TOKEN_QUERY.
    let owned = owned_by(unsafe { read(*token, TokenOwner, &mut normal) }?, service)?;
    // SAFETY: the token is open with TOKEN_QUERY throughout.
    let (bytes, normal, restricting, held) = unsafe {
        (
            read_user(*token, &mut user)?,
            read(*token, TokenGroups, &mut normal)?,
            read(*token, TokenRestrictedSids, &mut restricting)?,
            read(*token, TokenPrivileges, &mut held)?,
        )
    };
    Some(fits(
        user.sid(bytes)?,
        owned,
        &groups(normal)?,
        &groups(restricting)?,
        privileges(held)?,
        traversal()?,
        service,
    ))
}

/// Whether everything read from one token fits the profile of `service`, with
/// `owned` telling whether `service` is its default owner.
fn fits(
    user: &[u32],
    owned: bool,
    normal: &[Group],
    restricting: &[Group],
    held: &[[u32; PRIVILEGE]],
    traversal: LUID,
    service: &[u32; 5],
) -> bool {
    // LocalService.
    nt(user) == Some(&[19])
        && owned
        && runs_service(normal, service)
        && restricts_to(restricting, service)
        && only_traversal(held, traversal)
}

/// Whether `groups` show a service logon and `service` as the only service,
/// each once and enabled, and no Administrators, not even for denying access.
/// Other groups are not judged.
fn runs_service(groups: &[Group], service: &[u32; 5]) -> bool {
    let (mut logons, mut services) = (0, 0);
    for group in groups {
        match nt(group.sid) {
            Some([6]) if group.active() => logons += 1,
            // All Services, which every service has.
            Some([80, 0]) => {}
            Some([80, name @ ..]) if name == service && group.active() => services += 1,
            Some([6] | [80, ..] | [32, 544]) => return false,
            _ => {}
        }
    }
    (logons, services) == (1, 1)
}

/// Whether `groups` are exactly what a write-restricted service has: itself,
/// Everyone, Write Restricted and one logon SID, all enabled.
fn restricts_to(groups: &[Group], service: &[u32; 5]) -> bool {
    let has = |wanted: &dyn Fn(&[u32]) -> bool| groups.iter().any(|group| wanted(group.sid));
    // No SID is two of these, so four groups leave no room for another.
    groups.len() == 4
        && groups.iter().all(Group::active)
        && has(&|sid| is_service(sid, service))
        && has(&|sid| sid == EVERYONE)
        && has(&|sid| nt(sid) == Some(&[33]))
        && has(&|sid| matches!(nt(sid), Some([5, _, _])))
}

/// Whether a whole `sid` is exactly that of `service`.
fn is_service(sid: &[u32], service: &[u32; 5]) -> bool {
    matches!(nt(sid), Some([80, name @ ..]) if name == service)
}

/// `S-1-1-0`, in the form `whole_sid` returns.
const EVERYONE: [u32; 3] = [
    u32::from_ne_bytes([1, 1, 0, 0]),
    u32::from_ne_bytes([0, 0, 0, 1]),
    0,
];

/// The subauthorities of a whole `sid` issued by the NT authority.
fn nt(sid: &[u32]) -> Option<&[u32]> {
    let [first, second, subauthorities @ ..] = sid else {
        return None;
    };
    let [_, _, high @ ..] = first.to_ne_bytes();
    (high == [0, 0] && second.to_ne_bytes() == [0, 0, 0, 5]).then_some(subauthorities)
}

/// Whether `privileges` are `traversal` alone, and enabled.
fn only_traversal(privileges: &[[u32; PRIVILEGE]], traversal: LUID) -> bool {
    let &[[low, high, attributes]] = privileges else {
        return false;
    };
    (low, high) == (traversal.LowPart, traversal.HighPart.cast_unsigned())
        && attributes & (SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_REMOVED).0 == SE_PRIVILEGE_ENABLED.0
}

/// The value of `SeChangeNotifyPrivilege` on this computer.
fn traversal() -> Option<LUID> {
    let mut luid = LUID::default();
    // SAFETY: the name is a constant string and `luid` is a live local.
    unsafe { LookupPrivilegeValueW(PCWSTR::null(), SE_CHANGE_NOTIFY_NAME, &mut luid) }.ok()?;
    Some(luid)
}

/// Storage for one answer, aligned for the structures Windows writes there.
#[repr(C, align(8))]
struct Answer([u32; LIMIT / UNIT]);

impl Answer {
    const fn new() -> Self {
        Self([0; LIMIT / UNIT])
    }

    /// The units of a result of `bytes` bytes, if it is whole and fits.
    fn whole(&self, bytes: u32) -> Option<&[u32]> {
        let bytes = bytes as usize;
        if !bytes.is_multiple_of(UNIT) {
            return None;
        }
        self.0.get(..bytes / UNIT)
    }
}

/// Reads one answer about `token` with one call. One over `LIMIT` is refused.
///
/// # Safety
///
/// `token` must be a valid token handle opened with `TOKEN_QUERY`.
unsafe fn read(
    token: HANDLE,
    class: TOKEN_INFORMATION_CLASS,
    answer: &mut Answer,
) -> Option<&[u32]> {
    let mut bytes = 0;
    // SAFETY: `answer` has LIMIT usable bytes, aligned for every class read.
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some((&raw mut *answer).cast()),
            LIMIT as u32,
            &mut bytes,
        )
    }
    .ok()?;
    answer.whole(bytes)
}

/// One entry of a group list. It does not implement `Debug`, as it holds an
/// account's identity.
struct Group<'a> {
    sid: &'a [u32],
    attributes: u32,
}

impl Group<'_> {
    fn active(&self) -> bool {
        self.attributes & (ENABLED | DENY_ONLY) == ENABLED
    }
}

/// The SID at the address `low` and `high` make up, which came from `answer`, a
/// result still where Windows wrote it. `None` unless the SID lies whole and
/// valid within `answer`, no earlier than unit `start`. The address is only
/// compared as a number, never followed.
fn sid_at(answer: &[u32], low: u32, high: u32, start: usize) -> Option<&[u32]> {
    let address = (u64::from(high) << 32 | u64::from(low)) as usize;
    let offset = address.checked_sub(answer.as_ptr().addr())?;
    if !offset.is_multiple_of(UNIT) || offset / UNIT < start {
        return None;
    }
    whole_sid(answer.get(offset / UNIT..)?)
}

/// Whether `answer`, a whole `TOKEN_OWNER` result still where Windows wrote
/// it, names exactly `service`. `None` if it holds no whole and valid SID.
fn owned_by(answer: &[u32], service: &[u32; 5]) -> Option<bool> {
    let &[low, high, ..] = answer else {
        return None;
    };
    Some(is_service(sid_at(answer, low, high, OWNER)?, service))
}

/// Every group in `list`, a whole `TOKEN_GROUPS` result still where Windows
/// wrote it. `None` unless each SID lies whole and valid after the entries.
fn groups(list: &[u32]) -> Option<Vec<Group<'_>>> {
    let (header, rest) = list.split_at_checked(GROUPS)?;
    let entries = rest.as_chunks::<GROUP>().0.get(..header[0] as usize)?;
    let sids = GROUPS + entries.as_flattened().len();
    let group = |&[low, high, attributes, _]: &[u32; GROUP]| {
        let sid = sid_at(list, low, high, sids)?;
        Some(Group { sid, attributes })
    };
    entries.iter().map(group).collect()
}

/// Every privilege in `list`, a `TOKEN_PRIVILEGES` result that must hold
/// exactly as many as it counts.
fn privileges(list: &[u32]) -> Option<&[[u32; PRIVILEGE]]> {
    let (&count, rest) = list.split_first()?;
    let (entries, []) = rest.as_chunks() else {
        return None;
    };
    (entries.len() == count as usize).then_some(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package_scope::tests::sid;
    use std::cell::Cell;
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NO_TOKEN};

    const SERVICE: [u32; 5] = [11, 22, 33, 44, 55];
    /// Differs from `SERVICE` in the last part only.
    const OTHER: [u32; 5] = [11, 22, 33, 44, 56];
    const TRAVERSAL: LUID = LUID {
        LowPart: 23,
        HighPart: 0,
    };

    /// Every SID with its attributes.
    type List = Vec<(Vec<u32>, u32)>;

    fn service(name: [u32; 5]) -> Vec<u32> {
        sid(&[&[80], &name[..]].concat())
    }

    /// The groups measured for the profile, without most unrelated ones.
    fn normal() -> List {
        vec![
            (service(SERVICE), 14),
            (sid(&[6]), 7),
            (sid(&[80, 0]), 7),
            (EVERYONE.to_vec(), 7),
            (sid(&[32, 545]), 7),
        ]
    }

    fn restricting() -> List {
        vec![
            (service(SERVICE), 7),
            (EVERYONE.to_vec(), 7),
            (sid(&[5, 0, 1234]), 7),
            (sid(&[33]), 7),
        ]
    }

    /// Writes `list` as Windows lays it out and returns the size in units.
    fn fill(answer: &mut Answer, list: &List) -> usize {
        let base = answer.0.as_ptr().addr();
        let mut end = GROUPS + list.len() * GROUP;
        answer.0[0] = list.len() as u32;
        for (index, (sid, attributes)) in list.iter().enumerate() {
            answer.0[end..end + sid.len()].copy_from_slice(sid);
            point(answer, GROUPS + index * GROUP, base + end * UNIT);
            answer.0[GROUPS + index * GROUP + 2] = *attributes;
            end += sid.len();
        }
        end
    }

    /// Writes `address` to the pointer that starts at `unit`.
    fn point(answer: &mut Answer, unit: usize, address: usize) {
        answer.0[unit] = address as u32;
        answer.0[unit + 1] = (address as u64 >> 32) as u32;
    }

    /// Writes `sid` as Windows lays out an owner and returns the size in units.
    fn fill_owner(answer: &mut Answer, sid: &[u32]) -> usize {
        let end = OWNER + sid.len();
        answer.0[OWNER..end].copy_from_slice(sid);
        point(answer, 0, answer.0.as_ptr().addr() + OWNER * UNIT);
        end
    }

    /// What `judge` makes of `list` once laid out and read back.
    fn judged(judge: fn(&[Group], &[u32; 5]) -> bool, list: &List) -> bool {
        let mut answer = Answer::new();
        let units = fill(&mut answer, list);
        judge(&groups(&answer.0[..units]).expect("a whole list"), &SERVICE)
    }

    #[test]
    fn normal_groups_need_one_expected_service_and_logon() {
        assert!(judged(runs_service, &normal()));
        let mut plain = normal();
        plain.remove(2);
        assert!(judged(runs_service, &plain));

        // Missing, repeated, disabled and deny-only.
        for required in [0, 1] {
            let mut list = normal();
            let entry = list.remove(required);
            assert!(!judged(runs_service, &list));
            list.extend([entry.clone(), entry]);
            assert!(!judged(runs_service, &list));
            for attributes in [0, 3, DENY_ONLY, 7 | DENY_ONLY] {
                let mut list = normal();
                list[required].1 = attributes;
                assert!(!judged(runs_service, &list));
            }
        }
        let mut list = normal();
        list[0].0 = service(OTHER);
        assert!(!judged(runs_service, &list));
        // The same numbers from another authority name no service.
        list[0].0 = service(SERVICE);
        list[0].0[1] = u32::from_ne_bytes([0, 0, 0, 6]);
        assert!(!judged(runs_service, &list));

        // Beside the expected ones, whatever their attributes.
        for extra in [
            service(OTHER),
            sid(&[80]),
            sid(&[80, 1]),
            sid(&[80, 11, 22, 33, 44, 55, 66]),
            sid(&[32, 544]),
        ] {
            for attributes in [0, 7, DENY_ONLY] {
                let mut list = normal();
                list.push((extra.clone(), attributes));
                assert!(!judged(runs_service, &list));
            }
        }
    }

    #[test]
    fn restricting_groups_must_be_exactly_the_measured_four() {
        assert!(judged(restricts_to, &restricting()));
        let wrong = [
            service(OTHER),
            sid(&[80, 0]),
            sid(&[11]),
            sid(&[5, 1234]),
            sid(&[32, 545]),
        ];
        for index in 0..4 {
            let mut list = restricting();
            list.remove(index);
            assert!(!judged(restricts_to, &list));
            for attributes in [3, 7 | DENY_ONLY] {
                let mut list = restricting();
                list[index].1 = attributes;
                assert!(!judged(restricts_to, &list));
            }
            // In place of a required one, then beside all four.
            let repeated = restricting()[(index + 1) % 4].0.clone();
            for sid in wrong.iter().chain([&repeated]) {
                let mut list = restricting();
                list[index].0 = sid.clone();
                assert!(!judged(restricts_to, &list));
                let mut list = restricting();
                list.push((sid.clone(), 7));
                assert!(!judged(restricts_to, &list));
            }
        }
        // As for any process without restricting SIDs.
        assert!(!judged(restricts_to, &Vec::new()));
    }

    #[test]
    fn every_part_of_the_profile_is_required() {
        let fits = |user: &[u32], owner: &[u32], normal: &List, restricting: &List, held, name| {
            let [mut a, mut b, mut c] = [const { Answer::new() }; 3];
            let units = fill_owner(&mut a, owner);
            let owned = owned_by(&a.0[..units], name).expect("a whole owner");
            let units = (fill(&mut b, normal), fill(&mut c, restricting));
            let normal = groups(&b.0[..units.0]).expect("a whole list");
            let restricting = groups(&c.0[..units.1]).expect("a whole list");
            fits(
                user,
                owned,
                &normal,
                &restricting,
                &[[held, 0, 3]],
                TRAVERSAL,
                name,
            )
        };
        let (user, own) = (sid(&[19]), service(SERVICE));
        let mut authority = user.clone();
        authority[0] = u32::from_ne_bytes([1, 1, 0, 1]);
        let (normal, restricting) = (normal(), restricting());
        assert!(fits(&user, &own, &normal, &restricting, 23, &SERVICE));
        for user in [sid(&[18]), sid(&[19, 19]), own.clone(), authority] {
            assert!(!fits(&user, &own, &normal, &restricting, 23, &SERVICE));
        }
        // The owner Windows gives the service, then another service.
        for owner in [&user, &service(OTHER)] {
            assert!(!fits(&user, owner, &normal, &restricting, 23, &SERVICE));
        }
        assert!(!fits(&user, &own, &restricting, &restricting, 23, &SERVICE));
        assert!(!fits(&user, &own, &normal, &Vec::new(), 23, &SERVICE));
        assert!(!fits(&user, &own, &normal, &restricting, 24, &SERVICE));
        // An owner that fits does not make up for the groups.
        let other = service(OTHER);
        assert!(!fits(&user, &other, &normal, &restricting, 23, &OTHER));
    }

    #[test]
    fn an_owner_must_be_exactly_the_expected_service() {
        let mut authority = service(SERVICE);
        authority[1] = u32::from_ne_bytes([0, 0, 0, 6]);
        for (sid, expected) in [
            (service(SERVICE), true),
            (service(OTHER), false),
            (sid(&[19]), false),
            (sid(&[80, 11, 22, 33, 44]), false),
            (sid(&[80, 11, 22, 33, 44, 55, 66]), false),
            (sid(&[81, 11, 22, 33, 44, 55]), false),
            (authority, false),
        ] {
            let mut answer = Answer::new();
            let units = fill_owner(&mut answer, &sid);
            assert_eq!(owned_by(&answer.0[..units], &SERVICE), Some(expected));
            // Whatever follows the SID is no part of it.
            answer.0[units] = 66;
            assert_eq!(owned_by(&answer.0[..=units], &SERVICE), Some(expected));
        }
    }

    /// Unreadable is told apart from another owner.
    #[test]
    fn an_owner_must_lie_whole_within_the_reported_size() {
        let mut answer = Answer::new();
        let units = fill_owner(&mut answer, &service(SERVICE));
        let read = |answer: &Answer, bytes: usize| owned_by(answer.whole(bytes as u32)?, &SERVICE);
        assert_eq!(read(&answer, units * UNIT), Some(true));
        for short in 0..units * UNIT {
            assert_eq!(read(&answer, short), None, "{short} bytes");
        }

        let base = answer.0.as_ptr().addr();
        for bad in [
            0,
            base - UNIT,
            base,
            base + UNIT,
            base + OWNER * UNIT + 1,
            base + (units - 1) * UNIT,
            base + units * UNIT,
            base + LIMIT,
            usize::MAX,
        ] {
            point(&mut answer, 0, bad);
            assert_eq!(read(&answer, units * UNIT), None);
        }

        // A valid SID is still refused where the header or entries should be.
        let address = (base + OWNER * UNIT) as u64;
        let at = |start| sid_at(&answer.0, address as u32, (address >> 32) as u32, start);
        assert!(at(OWNER).is_some_and(|sid| sid == service(SERVICE)));
        assert!(at(OWNER + 1).is_none());
    }

    #[test]
    fn traversal_must_be_the_only_privilege_and_enabled() {
        for (list, expected) in [
            (&[1, 23, 0, 3][..], true),
            (&[1, 23, 0, 2], true),
            (&[0], false),
            (&[1, 23, 0, 0], false),
            (&[1, 23, 0, 1], false),
            (&[1, 23, 0, 6], false),
            (&[1, 24, 0, 3], false),
            (&[1, 23, 1, 3], false),
            (&[2, 23, 0, 3, 24, 0, 0], false),
            (&[2, 23, 0, 3, 23, 0, 3], false),
        ] {
            let privileges = privileges(list).expect("a whole list");
            assert_eq!(only_traversal(privileges, TRAVERSAL), expected);
        }
        for list in [
            &[][..],
            &[1],
            &[0, 0],
            &[1, 23, 0],
            &[1, 23, 0, 3, 0],
            &[0, 23, 0, 3],
            &[2, 23, 0, 3],
            &[u32::MAX, 23, 0, 3],
        ] {
            assert!(privileges(list).is_none());
        }
    }

    #[test]
    fn a_group_list_must_lie_whole_within_the_reported_size() {
        let mut answer = Answer::new();
        assert!(answer.whole(LIMIT as u32).is_some());
        for bytes in [1, 7, LIMIT as u32 + 4, u32::MAX - 3, u32::MAX] {
            assert!(answer.whole(bytes).is_none(), "{bytes} bytes");
        }
        assert!(groups(&[0; GROUPS]).is_some_and(|groups| groups.is_empty()));

        let units = fill(&mut answer, &restricting());
        assert!(groups(&answer.0[..units]).is_some_and(|groups| groups.len() == 4));
        for short in 0..units {
            assert!(groups(&answer.0[..short]).is_none(), "{short} units");
        }
        for count in [LIMIT as u32, u32::MAX] {
            answer.0[0] = count;
            assert!(groups(&answer.0).is_none(), "{count} groups");
        }

        // Addresses are only numbers here and are never followed.
        let base = answer.0.as_ptr().addr();
        let sids = base + (GROUPS + 4 * GROUP) * UNIT;
        for bad in [
            0,
            base - UNIT,
            // The header, then the last unit of the entries.
            base,
            sids - UNIT,
            sids + 1,
            // One unit, which is too short, then the end and beyond it.
            base + (units - 1) * UNIT,
            base + units * UNIT,
            base + LIMIT,
            usize::MAX - 3,
            usize::MAX,
        ] {
            fill(&mut answer, &restricting());
            point(&mut answer, GROUPS, bad);
            assert!(groups(&answer.0[..units]).is_none());
        }
        for (revision, count) in [(0, 6), (2, 6), (1, 0), (1, 16), (1, u8::MAX)] {
            fill(&mut answer, &restricting());
            answer.0[GROUPS + 4 * GROUP] = u32::from_ne_bytes([revision, count, 0, 0]);
            assert!(groups(&answer.0[..units]).is_none());
        }
    }

    #[test]
    fn a_match_needs_a_missing_thread_token_before_and_after() {
        let none = Err(ERROR_NO_TOKEN);
        for (threads, matched, expected, probes) in [
            ([none, none], true, true, 2),
            ([none, none], false, false, 1),
            ([Ok(()), none], true, false, 1),
            ([Err(ERROR_ACCESS_DENIED), none], true, false, 1),
            ([none, Ok(())], true, false, 2),
            ([none, Err(ERROR_ACCESS_DENIED)], true, false, 2),
        ] {
            let (probed, checked) = (Cell::new(0), Cell::new(false));
            let thread = || {
                let probe = probed.replace(probed.get() + 1);
                // The check runs only between the two.
                assert_eq!(checked.get(), probe == 1);
                threads[probe].map_err(|status| status.to_hresult().into())
            };
            let result = unimpersonated(thread, || {
                checked.set(true);
                matched
            });
            assert_eq!((result, probed.get()), (expected, probes));
        }
    }

    /// Holds for any account, as a list too long to read is refused as well.
    #[test]
    fn an_ordinary_process_is_refused() {
        assert!(!matches(&SERVICE));
    }

    /// Here the refusal must be a decision and not a failed read.
    #[test]
    #[ignore = "reads this process's own token, accounts whose lists fit the limit only"]
    fn an_ordinary_token_is_understood() {
        assert_eq!(sample(&SERVICE), Some(false));
    }
}

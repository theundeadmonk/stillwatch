//! Handing the ID of the new inventory file from the service that created it to
//! the installer that set up its location, once, over a local named pipe.
//!
//! Test-only like its parent, and nothing calls it outside tests. The installer
//! prepares the receiving end for one service and starts that service with its tag.
//! The service creates the file and sends the ID of just that file. Once the service
//! has stopped, the installer receives the ID and must still give it to `bind_file`,
//! which checks it against the location and name that the installer knows itself.
//!
//! Each end checks that Administrators own the pipe and that only SYSTEM,
//! Administrators and that service may open it. That says which account may send,
//! not which process or program did, nor that it succeeded or has stopped. The ID
//! alone is therefore neither proof nor permission. The tag only names the pipe. It
//! is no secret, but neither it nor the ID may be logged.
//!
//! There is one attempt. Nothing here waits for the other side, connects again,
//! retries, or removes what an attempt left behind.

use super::{ROLE_BYTES, ROLE_UNITS, create_inventory_file, read_descriptor, setup, three_rules};
use crate::{inspect, owner_lock::Refusal, writer_token};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use windows::{
    Win32::{
        Foundation::{ERROR_BROKEN_PIPE, ERROR_INSUFFICIENT_BUFFER, HANDLE},
        Security::{
            DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, OWNER_SECURITY_INFORMATION,
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_READ_ATTRIBUTES, FILE_SHARE_MODE,
            FILE_WRITE_DATA, OPEN_EXISTING, PIPE_ACCESS_INBOUND, READ_CONTROL, ReadFile,
            SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, SYNCHRONIZE, WriteFile,
        },
        System::{
            Pipes::{
                CreateNamedPipeW, PIPE_NOWAIT, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_TYPE_MESSAGE,
            },
            Registry::HKEY,
        },
    },
    core::{GUID, HRESULT, HSTRING, Owned},
};

/// Bytes in the one message, the file ID in little-endian order.
const MESSAGE: usize = size_of::<u64>();
/// The rights that the service has to the pipe: write data, read attributes and
/// permissions, and synchronize.
const RIGHTS: u32 = 0x0012_0082;
/// Bytes that Windows is asked to buffer for the installer.
const BUFFER: u32 = 32;

/// The installer's end of the pipe, for one attempt by one service.
///
/// The first program to open the pipe is the only one that ever can, even if it
/// sends nothing. Dropping this closes the pipe and loses any ID not yet received.
#[must_use = "the ID can only be received through this"]
pub struct FileIdReceiver {
    pipe: OwnedHandle,
    tag: u128,
}

impl FileIdReceiver {
    /// Tries once to create a new pipe that only SYSTEM, Administrators and the
    /// service with SID `S-1-5-80-` and then `service` may open. `None` gives no
    /// reason and leaves nothing behind.
    ///
    /// The caller must be the trusted, elevated installer, in the middle of the very
    /// first installation: `install_location` just succeeded, and the service has
    /// never run there. It must then start the service exactly once, with this `tag`
    /// and otherwise trusted arguments, and keep anything else from starting it or
    /// writing to the location. None of that is checked.
    pub fn prepare(service: &[u32; 5]) -> Option<Self> {
        let receiver = Self::create(&rules(RIGHTS, service))?;
        matches(receiver.pipe.as_handle(), RIGHTS, service).then_some(receiver)
    }

    /// Creates the pipe under a fresh name with the owner and rules in the SDDL text
    /// `rules`. What it then has is not checked.
    fn create(rules: &str) -> Option<Self> {
        let tag = GUID::new().ok()?.to_u128();
        if tag == 0 {
            return None;
        }
        let pipe = create_pipe(tag, rules)?;
        Some(Self { pipe, tag })
    }

    /// What `create_and_send_inventory_file` needs to find this pipe. Never zero.
    pub fn tag(&self) -> u128 {
        self.tag
    }

    /// Returns the ID that was sent, if the pipe holds exactly one whole message with
    /// a usable ID and the sender has closed its end. Never waits for either. `None`
    /// gives no reason, and closes the pipe all the same.
    ///
    /// The caller must first have confirmed that the service it started did what it
    /// was started for, reported success, and has stopped, and must keep it disabled.
    /// None of that can be told from the ID. It must then give the ID to `bind_file`,
    /// with the location and name that it knows itself, while the file is still closed
    /// and unused.
    ///
    /// Without an ID, or in any doubt, this installation must not be continued or
    /// tried again. An empty file that no record names may be left. Its ID must never
    /// be looked up instead, and the service must stay disabled until someone has
    /// looked into it.
    #[must_use = "the ID cannot be received again"]
    pub fn receive(self) -> Option<u64> {
        let pipe = self.pipe.as_handle();
        let mut message = [0; MESSAGE];
        // A longer message is an error, and what was read of it is not used.
        if read(pipe, &mut message).ok()? != MESSAGE {
            return None;
        }
        // Only this error means that nothing is left and the sender is gone. An empty
        // message would succeed, and a sender that is still there gives another error.
        let end = read(pipe, &mut [0; MESSAGE]).err()?;
        if end != ERROR_BROKEN_PIPE.to_hresult() {
            return None;
        }
        let id = u64::from_le_bytes(message);
        (![0, u64::MAX].contains(&id)).then_some(id)
    }
}

/// Tries once to create the inventory file with `create_inventory_file`, given all
/// but `tag` just as that requires, and to send its ID to the `FileIdReceiver` that
/// has `tag`. The pipe is opened and checked first, so without the right one no file
/// is created. The ID is not returned, and no other can be sent.
///
/// What `create_inventory_file` demands of its caller applies here too. `tag` must
/// come from the installer that started this service, as a trusted argument.
///
/// `Busy` comes only from opening the lock file, with nothing created. `Unavailable`
/// is anything else, and can leave an empty file behind. The same is true if the
/// process ends before this returns. Whatever this returns, even `Busy`, the attempt
/// is used up and must not be repeated, with this or another tag. The service must
/// report a failure as such and stop.
///
/// Success only means that Windows took the message, not that the installer received
/// it or that anything is on the disk. It is no permission to open the file. The calls
/// to Windows can block, including the one that sends.
#[must_use = "the service must report whether this succeeded"]
pub fn create_and_send_inventory_file(
    parent: &Owned<HKEY>,
    root: BorrowedHandle<'_>,
    name: &str,
    service: &[u32; 5],
    leaf: &str,
    tag: u128,
) -> Result<(), Refusal> {
    send_in_order(
        leaf,
        tag,
        || writer_token::matches(service),
        || open(tag).filter(|pipe| matches(pipe.as_handle(), RIGHTS, service)),
        || create_inventory_file(parent, root, name, service, leaf),
    )
}

/// Runs the steps of `create_and_send_inventory_file` in order, stopping at the first
/// that fails. Nothing is opened for an invalid `leaf` or `tag` or without the right
/// profile, and nothing is sent unless `create` returned it. The pipe that `open`
/// returns is closed before this returns.
fn send_in_order(
    leaf: &str,
    tag: u128,
    qualified: impl FnOnce() -> bool,
    open: impl FnOnce() -> Option<OwnedHandle>,
    create: impl FnOnce() -> Result<u64, Refusal>,
) -> Result<(), Refusal> {
    if tag == 0 || !inspect::valid_name(leaf) || !qualified() {
        return Err(Refusal::Unavailable);
    }
    let pipe = open().ok_or(Refusal::Unavailable)?;
    let id = create()?;
    send(pipe.as_handle(), &id.to_le_bytes()).ok_or(Refusal::Unavailable)
}

/// The pipe's name, always on this computer.
fn name(tag: u128) -> HSTRING {
    HSTRING::from(format!(r"\\.\pipe\stillwatch-inventory-file-{tag:032x}"))
}

/// The owner, Administrators, and the protected rules that `pipe_fits` requires, as
/// text that `rights` and `service` only add numbers to.
pub(super) fn rules(rights: u32, [a, b, c, d, e]: &[u32; 5]) -> String {
    format!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;{rights:#x};;;S-1-5-80-{a}-{b}-{c}-{d}-{e})")
}

/// Creates the only instance of the pipe that `tag` names, if there is none yet, with
/// the owner and rules in the SDDL text `rules`. It takes whole messages from one
/// program on this computer, and reading from it never waits.
fn create_pipe(tag: u128, rules: &str) -> Option<OwnedHandle> {
    let descriptor = setup::descriptor(rules)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        // Among the rest: not inherited by other processes.
        ..Default::default()
    };
    // SAFETY: the name ends in a NUL, and it, the attributes and their descriptor
    // outlive the call.
    let pipe = unsafe {
        CreateNamedPipeW(
            &name(tag),
            PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            0,
            BUFFER,
            0,
            Some(&attributes),
        )
    };
    if pipe.is_invalid() {
        return None;
    }
    // SAFETY: the successful call returned this new handle, adopted exactly once.
    Some(unsafe { OwnedHandle::from_raw_handle(pipe.0) })
}

/// Opens the pipe that `tag` names to send to it, without letting the other end act as
/// this process. Whose pipe it is remains to be checked.
fn open(tag: u128) -> Option<OwnedHandle> {
    // Exactly what the pipe's rules give the service. Asking for all of writing would
    // include creating another instance.
    let access = FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE;
    // SAFETY: the name ends in a NUL and outlives the call.
    let pipe = unsafe {
        CreateFileW(
            &name(tag),
            access.0,
            FILE_SHARE_MODE(0),
            None,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            None,
        )
    }
    .ok()?;
    // SAFETY: the successful call returned this new handle, adopted exactly once.
    Some(unsafe { OwnedHandle::from_raw_handle(pipe.0) })
}

/// Sends `message` whole. This can block if the pipe has no room for it.
fn send(pipe: BorrowedHandle<'_>, message: &[u8]) -> Option<()> {
    let mut sent = 0;
    // SAFETY: `message` and the live local `sent` outlive the call, which is
    // synchronous, and the handle is borrowed open.
    unsafe {
        WriteFile(
            HANDLE(pipe.as_raw_handle()),
            Some(message),
            Some(&mut sent),
            None,
        )
    }
    .ok()?;
    (sent as usize == message.len()).then_some(())
}

/// Reads the next message and returns its length, or why there is none or it does not
/// fit.
fn read(pipe: BorrowedHandle<'_>, message: &mut [u8; MESSAGE]) -> Result<usize, HRESULT> {
    let mut bytes = 0;
    // SAFETY: `message` and `bytes` are live for the call, which is synchronous, and
    // the handle is borrowed open.
    unsafe {
        ReadFile(
            HANDLE(pipe.as_raw_handle()),
            Some(message),
            Some(&mut bytes),
            None,
        )
    }
    .map_err(|error| error.code())?;
    Ok(bytes as usize)
}

/// Whether `pipe`, either end of it opened with `READ_CONTROL`, is owned by
/// Administrators and has exactly the protected rules proposed for `service`, which
/// give it `rights`. The group, any audit rules and an integrity label are not checked.
///
/// For a pipe, Windows was measured to report a size of zero once the descriptor was
/// read, so its size is asked for first.
pub(super) fn matches(pipe: BorrowedHandle<'_>, rights: u32, service: &[u32; 5]) -> bool {
    let mut needed = 0;
    // SAFETY: no buffer is given, `needed` is a live local, and the handle is borrowed
    // open.
    let asked = unsafe {
        GetKernelObjectSecurity(
            HANDLE(pipe.as_raw_handle()),
            (OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION).0,
            None,
            0,
            &mut needed,
        )
    };
    asked.is_err_and(|error| error.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult())
        && needed as usize == ROLE_BYTES
        && read_descriptor(pipe)
            .is_some_and(|(descriptor, bytes)| pipe_fits(bytes, &descriptor, rights, service))
}

/// Whether the descriptor, reported as `bytes` long or, as measured, as zero, is that
/// of a pipe set up for `service` with `rights`. A zero shows nothing about the size,
/// which `matches` has asked for before.
fn pipe_fits(bytes: u32, descriptor: &[u32; ROLE_UNITS], rights: u32, service: &[u32; 5]) -> bool {
    // Nothing is inherited.
    [0, ROLE_BYTES].contains(&(bytes as usize)) && three_rules(0, rights, descriptor, service)
}

/// All but one test use pipes that this user may open, with other rules than the real
/// one, whose owner only an administrator could set.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer_directory::{
        FileIdReceiver, create_and_send_inventory_file,
        tests::{Fixture, NAME, OTHER, SERVICE, converted},
    };
    use std::{cell::RefCell, fs};

    const ID: u64 = 0x0102_0304_0506_0708;
    /// The same as it is sent.
    const SENT: [u8; 8] = [8, 7, 6, 5, 4, 3, 2, 1];

    /// A pipe whose owner has only the rights that the real one gives the service.
    fn receiver() -> FileIdReceiver {
        FileIdReceiver::create("D:P(A;;0x120082;;;OW)").unwrap()
    }

    #[test]
    fn the_tag_only_fills_in_a_fixed_local_name() {
        for (tag, digits) in [
            (1, "00000000000000000000000000000001"),
            (u128::MAX, "ffffffffffffffffffffffffffffffff"),
        ] {
            let expected = format!(r"\\.\pipe\stillwatch-inventory-file-{digits}");
            assert_eq!(name(tag), HSTRING::from(expected));
        }
        let [first, second] = [receiver(), receiver()];
        assert_ne!(first.tag(), 0);
        assert_ne!(first.tag(), second.tag());
    }

    #[test]
    fn the_pipe_is_created_with_the_owner_and_rules_that_are_checked() {
        // The other rights are those for a pipe that the service reads from.
        for (rights, others) in [(RIGHTS, 0x0012_0081), (0x0012_0081, RIGHTS)] {
            for service in [SERVICE, [0, u32::MAX, 1, u32::MAX - 1, 2], [u32::MAX; 5]] {
                let (control, owner, dacl) = converted(&rules(rights, &service));
                // Laid out as Windows reports it for a pipe, owner first.
                let units = [&[control, 20, 0, 0, 36], &owner[..], &dacl].concat();
                let units: [u32; ROLE_UNITS] = units.try_into().unwrap();
                for bytes in [0, 128] {
                    assert!(
                        pipe_fits(bytes, &units, rights, &service),
                        "{service:?} {bytes}"
                    );
                }
                for bytes in [1, 124, 127, 129, 132, u32::MAX] {
                    assert!(!pipe_fits(bytes, &units, rights, &service), "{bytes} bytes");
                }
                assert!(!pipe_fits(0, &units, others, &service));
                for part in 0..5 {
                    let mut other = service;
                    other[part] ^= 1;
                    assert!(!pipe_fits(0, &units, rights, &other), "part {part}");
                }
                // Zero is no excuse for anything else in it.
                for bit in 0..ROLE_BYTES * 8 {
                    let mut changed = units;
                    changed[bit / 32] ^= 1 << (bit % 32);
                    assert!(!pipe_fits(0, &changed, rights, &service), "bit {bit}");
                }
            }
        }
        assert!(!pipe_fits(0, &[0; ROLE_UNITS], RIGHTS, &SERVICE));
    }

    #[test]
    fn a_pipe_with_another_owner_and_rules_is_refused_at_both_ends() {
        let receiver = receiver();
        assert!(!matches(receiver.pipe.as_handle(), RIGHTS, &SERVICE));
        let sender = open(receiver.tag()).unwrap();
        assert!(!matches(sender.as_handle(), RIGHTS, &SERVICE));
    }

    /// Without the rights to set the owner, this only shows that nothing is prepared.
    /// With them, the real pipe must also pass its own check.
    #[test]
    fn a_pipe_is_prepared_if_its_owner_can_be_set() {
        let allowed = FileIdReceiver::create(&rules(RIGHTS, &SERVICE)).is_some();
        assert_eq!(FileIdReceiver::prepare(&SERVICE).is_some(), allowed);
    }

    #[test]
    fn a_name_is_used_for_one_pipe_and_one_sender_only() {
        let receiver = receiver();
        let tag = receiver.tag();
        let taken = || create_pipe(tag, "D:P(A;;FA;;;OW)").is_none();
        assert!(taken());
        let sender = open(tag).unwrap();
        assert!(taken());
        assert!(open(tag).is_none());
        send(sender.as_handle(), &SENT).unwrap();
        drop(sender);
        // Not even once the first is gone.
        assert!(open(tag).is_none());
        assert_eq!(receiver.receive(), Some(ID));
        // Nor is there anything left to open then.
        assert!(open(tag).is_none());
    }

    #[test]
    fn only_one_whole_message_with_a_usable_id_is_received() {
        let received = |messages: &[&[u8]]| {
            let receiver = receiver();
            let sender = open(receiver.tag()).unwrap();
            for message in messages {
                send(sender.as_handle(), message).unwrap();
            }
            drop(sender);
            receiver.receive()
        };
        assert_eq!(received(&[&SENT]), Some(ID));
        let long = [&SENT[..], &[0]].concat();
        let refused: [&[&[u8]]; 11] = [
            &[],
            &[&[]],
            &[&SENT[..7]],
            &[&long],
            &[&SENT[..4], &SENT[4..]],
            &[&SENT, &SENT],
            &[&SENT, &[0]],
            &[&SENT, &[]],
            &[&[], &SENT],
            &[&[0; 8]],
            &[&[0xFF; 8]],
        ];
        for messages in refused {
            assert_eq!(received(messages), None, "{messages:?}");
        }
    }

    #[test]
    fn nothing_is_received_before_the_sender_has_come_and_gone() {
        assert_eq!(receiver().receive(), None);
        for sent in [false, true] {
            let receiver = receiver();
            let sender = open(receiver.tag()).unwrap();
            if sent {
                send(sender.as_handle(), &SENT).unwrap();
            }
            assert_eq!(receiver.receive(), None, "sent: {sent}");
            drop(sender);
        }
    }

    /// Sends to a pipe that this user may open, with the step `fails` failing, if any,
    /// and creating the file failing with `refusal`. Returns the result, the steps that
    /// ran, whether the pipe can still be opened, and what is then received.
    fn attempt(
        fails: &str,
        refusal: Refusal,
    ) -> (Result<(), Refusal>, Vec<&'static str>, bool, Option<u64>) {
        let receiver = receiver();
        let tag = receiver.tag();
        let ran = RefCell::new(Vec::new());
        let step = |label| {
            ran.borrow_mut().push(label);
            label != fails
        };
        let result = send_in_order(
            OTHER,
            tag,
            || step("qualify"),
            || step("open").then(|| open(tag).unwrap()),
            || step("create").then_some(ID).ok_or(refusal),
        );
        let unused = open(tag).is_some();
        (result, ran.into_inner(), unused, receiver.receive())
    }

    #[test]
    fn the_id_is_sent_only_if_the_file_was_created() {
        let all = ["qualify", "open", "create"];
        let unavailable = Err(Refusal::Unavailable);
        for (last, fails) in all[..2].iter().enumerate() {
            let expected = (unavailable, all[..=last].to_vec(), true, None);
            assert_eq!(attempt(fails, Refusal::Busy), expected, "{fails}");
        }
        // Either way the pipe was opened, so the attempt is used up.
        for refusal in [Refusal::Busy, Refusal::Unavailable] {
            let expected = (Err(refusal), all.to_vec(), false, None);
            assert_eq!(attempt("create", refusal), expected);
        }
        let sent = (Ok(()), all.to_vec(), false, Some(ID));
        assert_eq!(attempt("", Refusal::Busy), sent);
    }

    #[test]
    fn sending_fails_if_the_receiver_is_gone() {
        let receiver = receiver();
        let sender = open(receiver.tag()).unwrap();
        let create = || {
            drop(receiver);
            Ok(ID)
        };
        let result = send_in_order(OTHER, 1, || true, || Some(sender), create);
        assert_eq!(result, Err(Refusal::Unavailable));
    }

    #[test]
    fn an_invalid_tag_or_file_name_is_refused_before_any_step() {
        for (leaf, tag) in [(OTHER, 0), ("", 1), ("..", 1), ("data\\other", 1)] {
            let result = send_in_order(
                leaf,
                tag,
                || unreachable!(),
                || unreachable!(),
                || unreachable!(),
            );
            assert_eq!(result, Err(Refusal::Unavailable), "{leaf} {tag}");
        }
    }

    /// This process does not have the profile of a service, so nothing is opened, not
    /// even the pipe, and the empty key is never used.
    #[test]
    fn another_process_than_the_service_does_not_use_the_pipe() {
        let fixture = Fixture::new("handoff");
        let root = fixture.parent.as_handle();
        // SAFETY: a null key is not closed when dropped.
        let parent = unsafe { Owned::new(HKEY::default()) };
        let receiver = receiver();
        let tag = receiver.tag();
        let sent = create_and_send_inventory_file(&parent, root, NAME, &SERVICE, OTHER, tag);
        assert_eq!(sent, Err(Refusal::Unavailable));
        assert!(open(tag).is_some());
        assert_eq!(fs::read_dir(&fixture.folder.0).unwrap().count(), 0);
    }
}

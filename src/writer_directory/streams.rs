//! Connecting the monitor to one writer service over two local named pipes: records
//! one way, replies the other.
//!
//! Test-only like its parent, and nothing calls it outside tests. The monitor
//! prepares both pipes for one attempt and starts the service with their
//! `start_arguments`: their tag, its own process ID and whether it knows of a gap in
//! what was saved. The service reads these with `parse_start_arguments` and opens the
//! pipes with `open_streams`. Once the service says that it is running and ready, the
//! monitor opens its process as a `WriterProcess` and takes its ends with `connect`.
//! There are two pipes because one blocking handle could not read and write at the
//! same time.
//!
//! Each side checks, for both pipes, that Administrators own it, that only SYSTEM,
//! Administrators and that service may open it, and which process is at the other
//! end. Neither side can send or receive anything before its own checks passed.
//!
//! That is all it shows. A process ID can be reused, so it says neither who that
//! process is nor that it still runs. The writer must know both about the monitor. The
//! monitor must hold the writer's process, and `connect` checks that it has not exited,
//! but it may do so right after. A side that disconnected since may go unnoticed until
//! the streams are used. A connection is no sign that anything is or will be stored,
//! or that a writer may be started again, and neither is a failure to connect.
//!
//! There is one attempt. Nothing here waits for the other side, connects again or
//! retries. The tag is no secret, but neither it nor a process ID may be logged.

use super::{
    WriterProcess,
    handoff::{matches, rules},
    process::another_process,
    setup,
};
use crate::writer_token;
use std::{
    io::{PipeReader, PipeWriter},
    os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle},
    process,
};
use windows::{
    Win32::{
        Foundation::HANDLE,
        Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_SHARE_MODE, OPEN_EXISTING,
            PIPE_ACCESS_INBOUND, PIPE_ACCESS_OUTBOUND, SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT,
        },
        System::Pipes::{
            CreateNamedPipeW, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId,
            PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
        },
    },
    core::{GUID, HSTRING},
};

/// Bytes that Windows is asked to buffer in each pipe. Any one record fits today, but
/// nothing relies on that: a write waits for room, and a read may return a part.
const BUFFER: u32 = 8192;

/// What one of the two pipes carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stream {
    /// From the monitor to the service.
    Records,
    /// From the service to the monitor.
    Replies,
}

impl Stream {
    /// The pipe's name, always on this computer.
    fn name(self, tag: u128) -> HSTRING {
        let kind = match self {
            Self::Records => "records",
            Self::Replies => "replies",
        };
        HSTRING::from(format!(r"\\.\pipe\stillwatch-inventory-{kind}-{tag:032x}"))
    }

    /// All that the service may do with the pipe, and all that it asks for: read or
    /// write data, read attributes and permissions, and synchronize. All of writing
    /// would include creating another instance.
    fn rights(self) -> u32 {
        match self {
            Self::Records => 0x0012_0081,
            Self::Replies => 0x0012_0082,
        }
    }

    /// Creates the only instance of the pipe, if there is none yet, with the owner and
    /// rules in the SDDL text `rules`. It takes one program on this computer, and
    /// using it can block.
    fn create(self, tag: u128, rules: &str) -> Option<OwnedHandle> {
        let descriptor = setup::descriptor(rules)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            // Among the rest: not inherited by other processes.
            ..Default::default()
        };
        let (access, sent, received) = match self {
            Self::Records => (PIPE_ACCESS_OUTBOUND, BUFFER, 0),
            Self::Replies => (PIPE_ACCESS_INBOUND, 0, BUFFER),
        };
        // SAFETY: the name ends in a NUL, and it, the attributes and their descriptor
        // outlive the call.
        let pipe = unsafe {
            CreateNamedPipeW(
                &self.name(tag),
                access | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                sent,
                received,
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

    /// Opens the service's end of the pipe, without letting the other end act as this
    /// process. Whose pipe it is remains to be checked.
    fn open(self, tag: u128) -> Option<OwnedHandle> {
        // SAFETY: the name ends in a NUL and outlives the call.
        let pipe = unsafe {
            CreateFileW(
                &self.name(tag),
                self.rights(),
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
}

/// One side's ends of both pipes.
struct Ends {
    records: OwnedHandle,
    replies: OwnedHandle,
}

impl Ends {
    /// Gets both ends from `get`. If the second fails, the first is closed.
    fn new(get: impl Fn(Stream) -> Option<OwnedHandle>) -> Option<Self> {
        Some(Self {
            records: get(Stream::Records)?,
            replies: get(Stream::Replies)?,
        })
    }

    /// Whether both pipes have the owner and rules proposed for `service`, each with
    /// the rights for what it carries.
    fn protected(&self, service: &[u32; 5]) -> bool {
        matches(self.records.as_handle(), Stream::Records.rights(), service)
            && matches(self.replies.as_handle(), Stream::Replies.rights(), service)
    }

    /// Whether `query` gives the process ID `peer`, which must not be zero, for both.
    fn peer_is(&self, peer: u32, query: impl Fn(BorrowedHandle<'_>) -> Option<u32>) -> bool {
        let found = |end: &OwnedHandle| query(end.as_handle()) == Some(peer);
        peer != 0 && found(&self.records) && found(&self.replies)
    }
}

/// The process that opened the pipe whose creating end is `pipe`. `None` if none did.
fn client(pipe: BorrowedHandle<'_>) -> Option<u32> {
    let mut id = 0;
    // SAFETY: the handle is borrowed open and `id` is a live local.
    unsafe { GetNamedPipeClientProcessId(HANDLE(pipe.as_raw_handle()), &mut id) }.ok()?;
    Some(id)
}

/// The process that created the pipe whose opened end is `pipe`.
fn server(pipe: BorrowedHandle<'_>) -> Option<u32> {
    let mut id = 0;
    // SAFETY: the handle is borrowed open and `id` is a live local.
    unsafe { GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut id) }.ok()?;
    Some(id)
}

/// The monitor's ends of both pipes, for one attempt by one service.
///
/// The first program to open a pipe is the only one that ever can. Dropping this
/// closes both.
#[must_use = "the service can only connect while this is kept"]
pub struct PreparedStreams {
    ends: Ends,
    service: [u32; 5],
    tag: u128,
}

impl PreparedStreams {
    /// Tries once to create both pipes, new, for only SYSTEM, Administrators and the
    /// service with SID `S-1-5-80-` and then `service`. `None` gives no reason and
    /// leaves nothing behind.
    ///
    /// The caller must be the trusted, elevated monitor. It must know that no earlier
    /// writer is left, then start the service exactly once, with `start_arguments` and
    /// nothing else. None of that is checked.
    pub fn prepare(service: &[u32; 5]) -> Option<Self> {
        let prepared = Self::create(service, |stream| rules(stream.rights(), service))?;
        prepared.ends.protected(service).then_some(prepared)
    }

    /// Creates both pipes under a fresh tag, each with the owner and rules in the SDDL
    /// text that `rules` gives for it. What they then have is not checked.
    fn create(service: &[u32; 5], rules: impl Fn(Stream) -> String) -> Option<Self> {
        let tag = GUID::new().ok()?.to_u128();
        if tag == 0 {
            return None;
        }
        Some(Self {
            ends: Ends::new(|stream| stream.create(tag, &rules(stream)))?,
            service: *service,
            tag,
        })
    }

    /// What `open_streams` needs to find these pipes. Never zero.
    pub fn tag(&self) -> u128 {
        self.tag
    }

    /// The three strings to start the service with, for `parse_start_arguments`: the
    /// tag, the ID of this process, and `1` for a `known_gap` or `0` for none. They are
    /// for this attempt only and must not be stored, logged or used again.
    ///
    /// `known_gap` is whether the monitor knows or suspects that something it observed
    /// for this same trusted history was not saved, also over failed starts, or whether
    /// `StartupMark::known_gap` was true for this run, or the run has no such mark, as
    /// when it was refused the `MonitorLock`. Once that is so, it stays `true` for that
    /// history for the rest of the monitor's run, as neither a ready service nor a
    /// connection shows that `session::begin` committed it. A replacement for `retain`
    /// always gets `true`. A restart of the computer or a slow start is no gap by
    /// itself. `false` only means that none is reported, not that the history is
    /// complete.
    ///
    /// This tells what is known now. After a later loss, the monitor must not send
    /// `End` in this attempt, and must pass `true` to the next start. The database warns
    /// by itself of an attempt that began and did not finish, also after a `StartupMark`
    /// was cleared, and of any gap that an earlier attempt was told of. If the monitor
    /// ends before the database tells of a gap in either way, only a `StartupMark` that
    /// is still set can tell the next run.
    ///
    /// Pass exactly these three to `StartServiceW`, without the service's name: Windows
    /// put that before them for the service measured, which had its own process. Keep
    /// this and the strings until the call returns, and this until `connect`. The call
    /// can block, and its success does not show that the service is ready.
    pub fn start_arguments(&self, known_gap: bool) -> [HSTRING; 3] {
        arguments(self.tag, process::id(), known_gap)
    }

    /// Returns the streams to send records and to receive replies, in this order, if
    /// the process `writer` opened both pipes, they still have the right owner and
    /// rules, and after that `writer` has still not exited. Never waits for any of
    /// that. `None` gives no reason and closes both pipes, so the attempt is used up.
    ///
    /// The caller must have opened `writer` just before, for the service that it
    /// started with these `start_arguments`, as `WriterProcess::open` requires. It
    /// keeps `writer` either way, to see later whether that process exited. Neither
    /// `None` nor that exit alone permits starting another writer.
    ///
    /// Using the streams can block for as long as the service likes, so that must not
    /// happen where events are handled.
    #[must_use = "the streams cannot be taken again"]
    pub fn connect(self, writer: &WriterProcess) -> Option<(PipeWriter, PipeReader)> {
        self.connect_active(writer.id(), || writer.is_active())
    }

    /// Does what `connect` does for the process ID `writer`, with `active` telling
    /// whether that process has not exited. Asked last, and only if all else is right.
    fn connect_active(
        self,
        writer: u32,
        active: impl FnOnce() -> bool,
    ) -> Option<(PipeWriter, PipeReader)> {
        let Self { ends, service, .. } = self;
        (another_process(writer)
            && ends.peer_is(writer, client)
            && ends.protected(&service)
            && active())
        .then(|| (ends.records.into(), ends.replies.into()))
    }
}

/// The only accepted text for `tag`, `monitor` and `known_gap`: 32 lowercase
/// hexadecimal digits, as in the pipes' names, a decimal number without leading zeros,
/// and `0` or `1`.
fn arguments(tag: u128, monitor: u32, known_gap: bool) -> [HSTRING; 3] {
    let gap = if known_gap { "1" } else { "0" };
    [
        format!("{tag:032x}").into(),
        monitor.to_string().into(),
        gap.into(),
    ]
}

/// Reads what `start_arguments` wrote, and returns the `tag` and `monitor` for
/// `open_streams`, neither of them zero, and then the `known_gap` that the service must
/// pass to `session::begin` for this attempt. `None` gives no reason. The service must
/// then report a failure and stop before it uses the database, and must not try other
/// values.
///
/// `arguments` are the three strings after the service's name, all without their final
/// NUL. The caller must have received exactly four strings with that name, and must not
/// look for the NUL beyond 33 units in the first of the three, 11 in the second and 2
/// in the third.
///
/// This only checks how they are written. They may be left over from an earlier
/// attempt, and do not show who started the service or that nothing else is missing.
pub fn parse_start_arguments(arguments: &[&[u16]]) -> Option<(u128, u32, bool)> {
    const NO_GAP: u16 = b'0' as u16;
    const GAP: u16 = b'1' as u16;
    let &[tag, monitor, gap] = arguments else {
        return None;
    };
    let known_gap = match *gap {
        [NO_GAP] => false,
        [GAP] => true,
        _ => return None,
    };
    // Bounds the work before anything is converted.
    if tag.len() != 32 || !(1..=10).contains(&monitor.len()) {
        return None;
    }
    let id = u128::from_str_radix(&String::from_utf16(tag).ok()?, 16).ok()?;
    let process = String::from_utf16(monitor).ok()?.parse().ok()?;
    // Parsing also takes capitals, signs and leading zeros.
    let [first, second, _] = self::arguments(id, process, known_gap);
    (id != 0 && process != 0 && *first == *tag && *second == *monitor)
        .then_some((id, process, known_gap))
}

/// Tries once to open the pipes of the `PreparedStreams` that has `tag`, and returns
/// the streams to receive records and to send replies, in this order. Requires that
/// `writer_token::matches` accepts this process for `service`, before anything is
/// opened, and then that the process `monitor` created both pipes and that they have
/// the right owner and rules. What `writer_token::matches` demands of its caller
/// applies here too.
///
/// `tag` and `monitor` must come from the monitor that started this service, through
/// `parse_start_arguments`, and `monitor` must still run. That neither is zero and that
/// `monitor` is not this process is checked, but nothing else about them.
///
/// `None` gives no reason and leaves nothing open. The attempt is then used up and
/// must not be repeated, with this or another tag. The service must report that as a
/// failure and stop. Opening the pipes and using the streams can block.
#[must_use = "the streams cannot be opened again"]
pub fn open_streams(
    service: &[u32; 5],
    tag: u128,
    monitor: u32,
) -> Option<(PipeReader, PipeWriter)> {
    open_qualified(service, tag, monitor, || writer_token::matches(service))
}

/// Does what `open_streams` does, with `qualified` telling whether this process has
/// the right profile. Nothing is opened without it or for an unusable `tag` or
/// `monitor`.
fn open_qualified(
    service: &[u32; 5],
    tag: u128,
    monitor: u32,
    qualified: impl FnOnce() -> bool,
) -> Option<(PipeReader, PipeWriter)> {
    if tag == 0 || !another_process(monitor) || !qualified() {
        return None;
    }
    let ends = Ends::new(|stream| stream.open(tag))?;
    (ends.peer_is(monitor, server) && ends.protected(service))
        .then(|| (ends.records.into(), ends.replies.into()))
}

/// Most tests use pipes that this user may open, with other rules than the real ones,
/// whose owner only an administrator could set. Both ends are then in this process,
/// which the public functions refuse, so what they check is tested by its parts.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        delivery::worker::tests::bounded,
        writer_directory::{
            PreparedStreams, open_streams, parse_start_arguments, process::tests::Writer,
            tests::SERVICE,
        },
    };
    use std::{
        io::{Read, Write},
        thread,
    };

    const BOTH: [Stream; 2] = [Stream::Records, Stream::Replies];
    /// A process that always runs, and is neither this one nor the other end.
    const SYSTEM: u32 = 4;

    /// The pipe's owner has only the rights that the real one gives the service.
    fn owned(stream: Stream) -> String {
        format!("D:P(A;;{:#x};;;OW)", stream.rights())
    }

    fn prepared() -> PreparedStreams {
        PreparedStreams::create(&SERVICE, owned).unwrap()
    }

    fn opened(tag: u128) -> Option<Ends> {
        Ends::new(|stream| stream.open(tag))
    }

    /// Whether neither pipe of `tag` exists any more.
    fn free(tag: u128) -> bool {
        Ends::new(|stream| stream.create(tag, &owned(stream))).is_some()
    }

    #[test]
    fn the_tag_only_fills_in_two_fixed_local_names() {
        for (stream, kind) in BOTH.into_iter().zip(["records", "replies"]) {
            let expected = format!(r"\\.\pipe\stillwatch-inventory-{kind}-{:032x}", 0xAB);
            assert_eq!(stream.name(0xAB), HSTRING::from(expected));
        }
        let [first, second] = [prepared(), prepared()];
        assert_ne!(first.tag(), 0);
        assert_ne!(first.tag(), second.tag());
    }

    fn parsed(arguments: &[&str]) -> Option<(u128, u32, bool)> {
        let units: Vec<Vec<u16>> = arguments
            .iter()
            .map(|text| text.encode_utf16().collect())
            .collect();
        parse_start_arguments(&units.iter().map(Vec::as_slice).collect::<Vec<_>>())
    }

    #[test]
    fn start_arguments_have_one_exact_text_that_is_read_back() {
        for (tag, monitor, [first, second]) in [
            (1, 1, ["00000000000000000000000000000001", "1"]),
            (
                0x0123_4567_89AB_CDEF_0011_2233_4455_6677,
                1_234_567_890,
                ["0123456789abcdef0011223344556677", "1234567890"],
            ),
            (
                u128::MAX,
                u32::MAX,
                ["ffffffffffffffffffffffffffffffff", "4294967295"],
            ),
        ] {
            for (known_gap, third) in [(false, "0"), (true, "1")] {
                let texts = [first, second, third];
                assert_eq!(arguments(tag, monitor, known_gap), texts.map(HSTRING::from));
                assert_eq!(parsed(&texts), Some((tag, monitor, known_gap)));
            }
        }
    }

    /// Compares without printing, as these are a real tag and process ID.
    #[test]
    fn start_arguments_are_the_tag_then_this_process_and_the_known_gap() {
        let prepared = prepared();
        for known_gap in [false, true] {
            let [tag, monitor, gap] = prepared.start_arguments(known_gap);
            let read = parse_start_arguments(&[&tag, &monitor, &gap]);
            assert!(read == Some((prepared.tag(), process::id(), known_gap)));
        }
    }

    #[test]
    fn start_arguments_in_any_other_form_are_refused() {
        const TAG: &str = "0123456789abcdef0011223344556677";
        assert!(parsed(&[TAG, "10", "0"]).is_some());
        for wrong in [
            &[][..],
            &[TAG],
            // Without the gap, also with the service's name before them.
            &[TAG, "10"],
            &["service", TAG, "10"],
            &["service", TAG, "10", "0"],
            &[TAG, "10", "0", ""],
            &[TAG, "10", "0", "0"],
            // Swapped.
            &["10", TAG, "0"],
            &["0", "10", TAG],
            &[TAG, "0", "10"],
            &[TAG, "1", "10"],
        ] {
            assert_eq!(parsed(wrong), None, "{wrong:?}");
        }
        for tag in [
            "",
            "123456789abcdef0011223344556677",
            "00123456789abcdef0011223344556677",
            "00000000000000000000000000000000",
            "0123456789ABCDEF0011223344556677",
            "+123456789abcdef0011223344556677",
            "0x23456789abcdef0011223344556677",
            " 123456789abcdef0011223344556677",
            "0123456789abcdef001122334455667g",
            "0123456789abcdef001122334455667\0",
            "0123456789abcdef001122334455667\u{ff17}",
        ] {
            assert_eq!(parsed(&[tag, "10", "0"]), None, "{tag:?}");
        }
        for monitor in [
            "",
            "0",
            "010",
            "+10",
            "-10",
            " 10",
            "10 ",
            "a",
            "10\0",
            "1\u{ff10}",
            "4294967296",
            "9999999999",
            "10000000000",
        ] {
            assert_eq!(parsed(&[TAG, monitor, "0"]), None, "{monitor:?}");
        }
        for gap in [
            "", "2", "a", "00", "01", "10", "+1", "-1", " 1", "1 ", "\0", "1\0", "true",
            "\u{ff11}", "\u{131}", // The low byte of the latter is that of `1`.
        ] {
            assert_eq!(parsed(&[TAG, "10", gap]), None, "{gap:?}");
        }
        // Half of a surrogate pair, which no `str` can hold.
        let [tag, monitor, gap] = arguments(1, 1, false);
        for wrong in [
            [&[0xD800; 32][..], &monitor, &gap],
            [&tag, &[0xD800], &gap],
            [&tag, &monitor, &[0xD800]],
        ] {
            assert_eq!(parse_start_arguments(&wrong), None);
        }
    }

    /// Without the rights to set the owner, this only shows that nothing is prepared.
    /// With them, the real pipes must pass at both ends, and neither may have the
    /// rights of the other.
    #[test]
    fn streams_are_prepared_if_their_owner_can_be_set() {
        let real = |stream: Stream| rules(stream.rights(), &SERVICE);
        let prepared = PreparedStreams::prepare(&SERVICE);
        let allowed = PreparedStreams::create(&SERVICE, real).is_some();
        assert_eq!(prepared.is_some(), allowed);
        let Some(prepared) = prepared else { return };
        assert!(opened(prepared.tag()).unwrap().protected(&SERVICE));
        for wrong in BOTH {
            // Swaps reading and writing.
            let changed = |stream: Stream| {
                let swap = if stream == wrong { 3 } else { 0 };
                rules(stream.rights() ^ swap, &SERVICE)
            };
            let created = PreparedStreams::create(&SERVICE, changed).unwrap();
            assert!(!created.ends.protected(&SERVICE), "{wrong:?}");
        }
    }

    /// More than fits in a pipe, so each side has to wait for the other.
    #[test]
    fn each_stream_carries_bytes_one_way_until_it_is_closed() {
        fn carry(mut from: PipeWriter, mut to: PipeReader) {
            let sent: Vec<u8> = (0..5 * BUFFER).map(|at| (at % 251) as u8).collect();
            let expected = sent.clone();
            let sender = thread::spawn(move || from.write_all(&sent).unwrap());
            let mut received = Vec::new();
            to.read_to_end(&mut received).unwrap();
            sender.join().unwrap();
            assert!(received == expected);
        }
        bounded(|| {
            let monitor = prepared();
            let writer = opened(monitor.tag()).unwrap();
            carry(monitor.ends.records.into(), writer.records.into());
            carry(writer.replies.into(), monitor.ends.replies.into());
        });
    }

    #[test]
    fn both_ends_of_both_pipes_must_belong_to_the_expected_process() {
        let monitor = prepared();
        let writer = opened(monitor.tag()).unwrap();
        let own = process::id();
        assert!(monitor.ends.peer_is(own, client));
        assert!(writer.peer_is(own, server));
        for other in [0, SYSTEM, own ^ 4] {
            assert!(!monitor.ends.peer_is(other, client), "{other}");
            assert!(!writer.peer_is(other, server), "{other}");
        }
        // One wrong, unknown or zero answer is enough, whichever pipe it is for.
        for wrong in [None, Some(0), Some(SYSTEM)] {
            for (first, second) in [(wrong, Some(own)), (Some(own), wrong)] {
                let records = monitor.ends.records.as_raw_handle();
                let query = |end: BorrowedHandle<'_>| {
                    if end.as_raw_handle() == records {
                        first
                    } else {
                        second
                    }
                };
                assert!(!monitor.ends.peer_is(own, query), "{first:?} {second:?}");
            }
        }
        assert!(!monitor.ends.peer_is(0, |_| Some(0)));
    }

    #[test]
    fn a_pipe_that_nobody_opened_has_no_peer() {
        assert!(!prepared().ends.peer_is(process::id(), client));
        for stream in BOTH {
            let monitor = prepared();
            let _opened = stream.open(monitor.tag()).unwrap();
            assert!(!monitor.ends.peer_is(process::id(), client), "{stream:?}");
        }
    }

    /// Fails unless the other ends of both pipes are closed. Bounded, as reading from
    /// one that is still open would wait.
    fn assert_closed(Ends { records, replies }: Ends) {
        bounded(move || {
            let read = PipeReader::from(records).read(&mut [0]);
            assert_eq!(read.unwrap(), 0);
            assert!(PipeWriter::from(replies).write(&[0]).is_err());
        });
    }

    #[test]
    fn a_refused_connection_closes_both_pipes() {
        // Not opened, opened by this process, and expected from another one.
        for (open, writer) in [
            (false, SYSTEM),
            (true, 0),
            (true, process::id()),
            (true, SYSTEM),
        ] {
            let monitor = prepared();
            let tag = monitor.tag();
            let other = open.then(|| opened(tag).unwrap());
            let result = monitor.connect_active(writer, || unreachable!());
            assert!(result.is_none());
            if let Some(other) = other {
                assert_closed(other);
            }
            assert!(free(tag));
        }
    }

    /// The pipes are refused in any case, as this process opened them. So this checks
    /// the writer's state separately.
    #[test]
    fn a_checked_writer_that_did_not_open_the_pipes_is_refused() {
        let mut writer = Writer::start();
        let process = writer.open().unwrap();
        assert!(process.is_active());
        writer.end();
        assert!(!process.is_active());
        let monitor = prepared();
        let tag = monitor.tag();
        let other = opened(tag).unwrap();
        assert!(monitor.connect(&process).is_none());
        assert_closed(other);
        assert!(free(tag));
        // Still there to tell.
        assert!(process.has_exited());
    }

    #[test]
    fn nothing_is_opened_without_the_right_profile_and_arguments() {
        let monitor = prepared();
        let tag = monitor.tag();
        for (tag, peer) in [(0, SYSTEM), (tag, 0), (tag, process::id())] {
            let result = open_qualified(&SERVICE, tag, peer, || unreachable!());
            assert!(result.is_none());
        }
        // This process does not have the profile of a service.
        assert!(open_streams(&SERVICE, tag, SYSTEM).is_none());
        assert!(!monitor.ends.peer_is(process::id(), client));
        // With it, both are opened, but they are not from that process.
        assert!(open_qualified(&SERVICE, tag, SYSTEM, || true).is_none());
        assert!(opened(tag).is_none());
    }

    /// The rules of these pipes let this user in, so they are not the right ones.
    #[test]
    fn pipes_with_another_owner_and_rules_are_refused_at_both_ends() {
        let monitor = prepared();
        let writer = opened(monitor.tag()).unwrap();
        assert!(!monitor.ends.protected(&SERVICE));
        assert!(!writer.protected(&SERVICE));
    }

    #[test]
    fn a_name_is_used_for_one_pipe_and_one_program_only() {
        let monitor = prepared();
        let tag = monitor.tag();
        let taken = || BOTH.map(|stream| stream.create(tag, &owned(stream)).is_none());
        assert_eq!(taken(), [true; 2]);
        let writer = opened(tag).unwrap();
        assert_eq!(BOTH.map(|stream| stream.open(tag).is_none()), [true; 2]);
        drop(writer);
        // Not even once the first is gone.
        assert_eq!(BOTH.map(|stream| stream.open(tag).is_none()), [true; 2]);
        assert_eq!(taken(), [true; 2]);
        drop(monitor);
        assert!(free(tag));
    }

    #[test]
    fn a_failure_with_the_second_pipe_closes_the_first() {
        let tag = GUID::new().unwrap().to_u128();
        let replies = Stream::Replies.create(tag, &owned(Stream::Replies));
        assert!(!free(tag));
        drop(replies);
        // Would fail if the first were still there.
        let records = Stream::Records.create(tag, &owned(Stream::Records));
        let mut records = PipeWriter::from(records.unwrap());
        assert!(opened(tag).is_none());
        // The first was opened, and is closed again.
        assert!(Stream::Records.open(tag).is_none());
        assert!(records.write(&[0]).is_err());
    }
}

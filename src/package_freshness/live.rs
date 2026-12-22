//! Copying one live process start out of its ETW callback, with optional
//! evidence of which process instance it describes.
//!
//! This module is test-only, as its parent is. No trace delivers events to it
//! and nothing in the monitor, the commands or the output uses it.
//!
//! The process ID and image name are read as the monitor reads them and never
//! depend on the evidence. The evidence is what the same event said about
//! itself. It is unverified: it proves neither who wrote the event nor whose
//! process it was, and a package name in it is a claim, not a result. So
//! outside this module an observation gives up only its ordinary data.
//!
//! `decide` is the policy for a future check of that evidence against one
//! process. No supported way to find that process is known, so only generated
//! tests call it and nothing here supplies it with a real one.

use super::{Correlation, Gate};
use crate::{
    package_identity::{FullName, Identity, Outcome},
    package_match::{Evidence, Index},
    package_scope::Detail,
};
use windows::{
    Win32::System::Diagnostics::Etw::{
        EVENT_HEADER, EVENT_RECORD, PROPERTY_DATA_DESCRIPTOR, TdhGetPropertySize,
    },
    core::{PCWSTR, w},
};

/// The provider's ProcessStart event.
const PROCESS_START: u16 = 1;
/// The only ProcessStart version whose evidence is read.
const VERSION: u8 = 4;
/// Most UTF-16 units read of an image name, including the terminator.
const UNITS: usize = 1024;

/// One process start, owning everything it holds. It does not implement
/// `Debug`, as it holds names.
pub struct Observation {
    pid: u32,
    image: String,
    instance: Option<Instance>,
}

impl Observation {
    /// The process ID and the unchanged NT image name. Drops the evidence.
    pub fn into_ordinary(self) -> (u32, String) {
        (self.pid, self.image)
    }
}

/// What one event said about its process instance, complete or not kept.
struct Instance {
    /// ProcessSequenceNumber, never zero.
    sequence: u64,
    /// CreateTime as a `FILETIME` number, never zero.
    created: u64,
    package: Claim,
}

/// What the event's package field said.
enum Claim {
    /// A valid ASCII full name.
    Named(FullName),
    /// An empty field, which alone does not mean there is no package.
    Empty,
}

/// Copies a Kernel-Process start event. `None` if it is another event or its
/// process ID or image name cannot be read or decoded. Evidence that is
/// missing, malformed or from another event version is left out, which
/// changes nothing else.
///
/// # Safety
///
/// If the header of `event` names a Kernel-Process start event of any version,
/// the record must be complete and well formed for TDH, conforming to the
/// matching schema, with all data it references (payload, extended data) valid
/// and unchanged for the call: a record during its real ETW callback, or
/// equivalently well-formed generated data. For any other header only the
/// header is read. Nothing borrowed from the record outlives the call.
pub unsafe fn capture(event: &EVENT_RECORD) -> Option<Observation> {
    sequence(
        &event.EventHeader,
        |name, buffer| crate::property(event, name, buffer),
        |name| {
            let field = [PROPERTY_DATA_DESCRIPTOR {
                PropertyName: name.as_ptr() as u64,
                ArrayIndex: u32::MAX,
                ..Default::default()
            }];
            let mut bytes = 0;
            // SAFETY: the caller keeps the record live and well formed, and
            // `sequence` passes only static UTF-16 names.
            let status = unsafe { TdhGetPropertySize(event, None, &field, &mut bytes) };
            (status == 0).then_some(bytes)
        },
        // SAFETY: the caller keeps the same promise.
        || unsafe { crate::package_identity::from_event(event) },
    )
}

/// The order of one capture. `value` fills a buffer with a named property and
/// `size` gives a property's size in bytes. Each runs at most once per name,
/// and `package` at most once, last.
fn sequence(
    header: &EVENT_HEADER,
    mut value: impl FnMut(PCWSTR, &mut [u8]) -> bool,
    size: impl FnMut(PCWSTR) -> Option<u32>,
    package: impl FnOnce() -> Identity,
) -> Option<Observation> {
    let descriptor = &header.EventDescriptor;
    if header.ProviderId != crate::PROVIDER || descriptor.Id != PROCESS_START {
        return None;
    }
    let mut pid = [0; 4];
    if !value(w!("ProcessID"), &mut pid) {
        return None;
    }
    let mut image = [0u16; UNITS];
    // SAFETY: a u16 array is contiguous and every bit pattern is a valid u16.
    // The view covers exactly the array and is not used after the read.
    let bytes =
        unsafe { std::slice::from_raw_parts_mut(image.as_mut_ptr().cast(), size_of_val(&image)) };
    if !value(w!("ImageName"), bytes) {
        return None;
    }
    let pid = u32::from_le_bytes(pid);
    let image = crate::image_name(&image)?;
    let instance = if descriptor.Version == VERSION {
        instance(pid, &image, value, size, package)
    } else {
        None
    };
    Some(Observation {
        pid,
        image,
        instance,
    })
}

/// Reads the evidence of a version 4 event whose ordinary data was `pid` and
/// `image`, stopping at the first part that does not qualify.
fn instance(
    pid: u32,
    image: &str,
    mut value: impl FnMut(PCWSTR, &mut [u8]) -> bool,
    mut size: impl FnMut(PCWSTR) -> Option<u32>,
    package: impl FnOnce() -> Identity,
) -> Option<Instance> {
    if pid == 0 || image.is_empty() {
        return None;
    }
    // The ordinary reads accept a field that is short, unterminated or longer
    // than its name. The exact sizes do not. The name was decoded strictly, so
    // it encodes back to the units before the first terminator.
    let image_bytes = 2 * (image.encode_utf16().count() as u32 + 1);
    if size(w!("ProcessID"))? != 4 || size(w!("ImageName"))? != image_bytes {
        return None;
    }
    let mut number = |name| {
        let mut bytes = [0; 8];
        if size(name)? != 8 || !value(name, &mut bytes) {
            return None;
        }
        Some(u64::from_le_bytes(bytes)).filter(|&number| number != 0)
    };
    let sequence = number(w!("ProcessSequenceNumber"))?;
    let created = number(w!("CreateTime"))?;
    let package = match package().outcome {
        Outcome::Present(name) if name.as_str().is_ascii() => Claim::Named(name),
        Outcome::EmptyEvent => Claim::Empty,
        _ => return None,
    };
    Some(Instance {
        sequence,
        created,
        package,
    })
}

/// One process object that might be an observation's, and what was read from
/// it. Its supplier must keep `process` the same object throughout.
struct Candidate<P> {
    pid: u32,
    sequence: u64,
    created: u64,
    image: String,
    process: P,
}

/// An observation's ordinary data, and its package only if verified. It does
/// not implement `Debug`, as it holds names.
struct Decision {
    pid: u32,
    image: String,
    package: Option<Package>,
}

/// A package answer from the gate that the event also gave.
enum Package {
    Verified(Evidence),
    NoPackage,
}

/// Whether `candidate` has everything the event said about its process. That
/// alone authenticates neither.
fn matches<P>(pid: u32, image: &str, instance: &Instance, candidate: &Candidate<P>) -> bool {
    candidate.pid == pid
        && candidate.sequence == instance.sequence
        && candidate.created == instance.created
        && candidate.image == image
}

/// Decides what `observation` may say about its package. Each step runs at
/// most once and only if every step before it succeeded: `find` looks for a
/// candidate by process ID, then `check` runs inside the gate on that same
/// candidate's process. Only the gate's final answer counts, and only if the
/// event agrees with it. The ordinary data is kept on every path.
fn decide<C: FnMut() -> Option<u64>, P>(
    observation: Observation,
    find: impl FnOnce(u32) -> Option<Candidate<P>>,
    gate: &mut Gate<C>,
    check: impl for<'a> FnOnce(&P, &'a Index) -> Detail<'a>,
) -> Decision {
    let Observation {
        pid,
        image,
        instance,
    } = observation;
    let package = instance.and_then(|instance| {
        let candidate = find(pid)?;
        if !matches(pid, &image, &instance, &candidate) {
            return None;
        }
        let answer = gate.correlate_with(|index| check(&candidate.process, index));
        match (instance.package, answer.ok()?) {
            // Both names are ASCII and compared whole, as the gate's are.
            (Claim::Named(name), Correlation::Unique(evidence))
                if name.as_str().eq_ignore_ascii_case(&evidence.full_name) =>
            {
                Some(Package::Verified(evidence))
            }
            (Claim::Empty, Correlation::NoPackage) => Some(Package::NoPackage),
            _ => None,
        }
    });
    Decision {
        pid,
        image,
        package,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        package_freshness::Signal,
        package_identity::{Source, Version, full_name},
        package_match::{Pass, Row, VersionCheck},
    };
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };
    use windows::core::GUID;

    const PID: u32 = 4244;
    const IMAGE: &str = r"\Device\HarddiskVolume3\Contoso\example.exe";
    const SEQUENCE: u64 = 0x0000_0001_0000_0203;
    const CREATED: u64 = 0x01DC_7300_1234_5678;
    const X64: &str = "Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe";
    const X64_UPPER: &str = "CONTOSO.EXAMPLE_1.2.3.4_X64__8WEKYB3D8BBWE";
    const X86: &str = "Contoso.Example_1.2.3.4_x86__8wekyb3d8bbwe";
    const NEWER: &str = "Contoso.Example_1.2.3.5_x64__8wekyb3d8bbwe";

    /// Every read of a complete capture, in order.
    const READS: [&str; 9] = [
        "ProcessID",
        "ImageName",
        "size of ProcessID",
        "size of ImageName",
        "size of ProcessSequenceNumber",
        "ProcessSequenceNumber",
        "size of CreateTime",
        "CreateTime",
        "package",
    ];

    /// One generated property: its bytes, whether reading them succeeds and
    /// the size reported for them. A failed read still writes the bytes.
    struct Field {
        bytes: Vec<u8>,
        readable: bool,
        size: Option<u32>,
    }

    impl Field {
        fn new(bytes: &[u8]) -> Self {
            Self {
                bytes: bytes.to_vec(),
                readable: true,
                size: Some(bytes.len() as u32),
            }
        }

        fn units(units: &[u16]) -> Self {
            let bytes: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
            Self::new(&bytes)
        }

        /// `text` with its terminator.
        fn text(text: &str) -> Self {
            Self::units(&terminated(text))
        }

        fn number(number: u64) -> Self {
            Self::new(&number.to_le_bytes())
        }

        fn unreadable(self) -> Self {
            Self {
                readable: false,
                ..self
            }
        }
    }

    fn terminated(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    fn name(text: &str) -> FullName {
        full_name(&terminated(text)).expect("a valid generated name")
    }

    /// One generated start event.
    struct Start {
        header: EVENT_HEADER,
        pid: Field,
        image: Field,
        sequence: Field,
        created: Field,
        package: Outcome,
    }

    impl Start {
        fn new(package: Outcome) -> Self {
            let mut header = EVENT_HEADER {
                ProviderId: crate::PROVIDER,
                ..Default::default()
            };
            header.EventDescriptor.Id = PROCESS_START;
            header.EventDescriptor.Version = VERSION;
            Self {
                header,
                pid: Field::new(&PID.to_le_bytes()),
                image: Field::text(IMAGE),
                sequence: Field::number(SEQUENCE),
                created: Field::number(CREATED),
                package,
            }
        }

        fn named(package: &str) -> Self {
            Self::new(Outcome::Present(name(package)))
        }

        fn version(version: u8) -> Self {
            let mut start = Self::named(X64);
            start.header.EventDescriptor.Version = version;
            start
        }

        fn field(&self, name: &str) -> &Field {
            match name {
                "ProcessID" => &self.pid,
                "ImageName" => &self.image,
                "ProcessSequenceNumber" => &self.sequence,
                "CreateTime" => &self.created,
                _ => panic!("read {name}"),
            }
        }

        /// Captures this event and requires exactly the first `reads` of
        /// `READS`. The event is gone when this returns.
        fn capture(mut self, reads: usize) -> Option<Observation> {
            // SAFETY: `sequence` passes only static terminated names.
            let text = |name: PCWSTR| unsafe { name.to_string() }.expect("a valid name");
            let package = std::mem::replace(&mut self.package, Outcome::Invalid);
            let log = RefCell::new(Vec::new());
            let observation = sequence(
                &self.header,
                |name, buffer| {
                    let name = text(name);
                    let field = self.field(&name);
                    log.borrow_mut().push(name);
                    // As TDH does, refuse a buffer smaller than the field.
                    let Some(buffer) = buffer.get_mut(..field.bytes.len()) else {
                        return false;
                    };
                    buffer.copy_from_slice(&field.bytes);
                    field.readable
                },
                |name| {
                    let name = text(name);
                    log.borrow_mut().push(format!("size of {name}"));
                    self.field(&name).size
                },
                || {
                    log.borrow_mut().push("package".to_owned());
                    Identity {
                        source: Source::Event,
                        outcome: package,
                    }
                },
            );
            assert_eq!(*log.borrow(), READS[..reads]);
            observation
        }

        /// Captures all of this event.
        fn complete(self) -> Observation {
            let observation = self.capture(READS.len()).expect("ordinary data");
            assert!(observation.instance.is_some());
            observation
        }
    }

    /// The package name in `observation`, or an empty string for an empty
    /// field. `None` without evidence.
    fn claim(observation: &Observation) -> Option<&str> {
        match &observation.instance.as_ref()?.package {
            Claim::Named(name) => Some(name.as_str()),
            Claim::Empty => Some(""),
        }
    }

    #[test]
    fn other_events_are_refused_without_a_read() {
        let mut provider = Start::named(X64);
        provider.header.ProviderId = GUID::from_u128(crate::PROVIDER.to_u128() ^ 1);
        let mut id = Start::named(X64);
        id.header.EventDescriptor.Id = 2;
        for start in [provider, id] {
            let record = EVENT_RECORD {
                EventHeader: start.header,
                ..Default::default()
            };
            // SAFETY: the header names another event, so only it is read.
            assert!(unsafe { capture(&record) }.is_none());
            assert!(start.capture(0).is_none());
        }
    }

    #[test]
    fn a_version_4_start_is_copied_whole_with_one_read_of_each_part() {
        for (package, claimed) in [
            (Outcome::Present(name(X64)), X64),
            (Outcome::EmptyEvent, ""),
        ] {
            let observation = Start::new(package).complete();
            assert!(claim(&observation) == Some(claimed));
            let instance = observation.instance.as_ref().expect("evidence");
            assert_eq!((instance.sequence, instance.created), (SEQUENCE, CREATED));
            assert!(observation.into_ordinary() == (PID, IMAGE.to_owned()));
        }
        // All 64 bits count, including when the low half is zero.
        for number in [1, 1 << 32, 1 << 63, u64::MAX] {
            let mut start = Start::named(X64);
            start.sequence = Field::number(number);
            start.created = Field::number(!number | 1);
            let instance = start.complete().instance.expect("evidence");
            assert_eq!(instance.sequence, number);
            assert_eq!(instance.created, !number | 1);
        }
    }

    #[test]
    fn other_versions_give_only_ordinary_data() {
        for version in [0, 1, 2, 3, 5, u8::MAX] {
            let observation = Start::version(version).capture(2).expect("ordinary data");
            assert!(observation.instance.is_none(), "version {version}");
            assert!(observation.into_ordinary() == (PID, IMAGE.to_owned()));
        }
    }

    #[test]
    fn unreadable_ordinary_data_is_no_observation() {
        const X: u16 = b'x' as u16;
        let mut pid = Start::named(X64);
        pid.pid = pid.pid.unreadable();
        assert!(pid.capture(1).is_none());
        for image in [
            Field::text(IMAGE).unreadable(),
            // No terminator within the buffer, and a field larger than it.
            Field::units(&[X; UNITS]),
            Field::text(&"x".repeat(UNITS)),
            // Half of a surrogate pair, and both halves in the wrong order.
            Field::units(&[X, 0xD83D, 0]),
            Field::units(&[0xDE00, 0xD83D, 0]),
        ] {
            let mut start = Start::named(X64);
            start.image = image;
            assert!(start.capture(2).is_none());
        }
    }

    #[test]
    fn images_are_kept_exactly_up_to_the_longest() {
        let longest = "x".repeat(UNITS - 1);
        let wide = format!("x{}", "\u{1F600}".repeat((UNITS - 2) / 2));
        assert_eq!(wide.encode_utf16().count(), UNITS - 1);
        for image in ["x", r"\Device\É\..\a/B. ", "\u{1F600}", &longest, &wide] {
            let mut start = Start::named(X64);
            start.image = Field::text(image);
            assert!(start.complete().into_ordinary() == (PID, image.to_owned()));
        }
    }

    #[test]
    fn unusable_evidence_stops_there_and_leaves_the_ordinary_data() {
        type Change = fn(&mut Start);
        // Each change, and how many reads happen before it stops the rest.
        let cases: [(usize, Change); 27] = [
            (3, |start| start.pid.size = None),
            (3, |start| start.pid.size = Some(0)),
            (3, |start| start.pid.size = Some(3)),
            (3, |start| start.pid.size = Some(8)),
            (4, |start| start.image.size = None),
            (4, |start| start.image.size = Some(0)),
            (4, |start| start.image.size = Some(u32::MAX)),
            (4, |start| {
                start.image.size = start.image.size.map(|size| size - 1)
            }),
            (4, |start| {
                start.image.size = start.image.size.map(|size| size + 1)
            }),
            // Unterminated, then with units after the terminator. The first
            // decodes only because the buffer was zeroed.
            (4, |start| {
                start.image = Field::units(&terminated(IMAGE)[..IMAGE.len()])
            }),
            (4, |start| {
                start.image = Field::text(&format!("{IMAGE}\0ignored"))
            }),
            (4, |start| {
                start.image = Field::units(&[terminated(IMAGE), vec![0]].concat())
            }),
            (5, |start| start.sequence.size = None),
            (5, |start| start.sequence.size = Some(0)),
            (5, |start| start.sequence.size = Some(4)),
            (5, |start| start.sequence.size = Some(9)),
            (6, |start| start.sequence.readable = false),
            (6, |start| start.sequence = Field::number(0)),
            (7, |start| start.created.size = None),
            (7, |start| start.created.size = Some(0)),
            (7, |start| start.created.size = Some(4)),
            (7, |start| start.created.size = Some(9)),
            (8, |start| start.created.readable = false),
            (8, |start| start.created = Field::number(0)),
            (9, |start| start.package = Outcome::Unavailable),
            (9, |start| start.package = Outcome::Invalid),
            // Not an answer an event can give.
            (9, |start| start.package = Outcome::NoPackage),
        ];
        for (case, (reads, change)) in cases.into_iter().enumerate() {
            let mut start = Start::named(X64);
            change(&mut start);
            let observation = start.capture(reads).expect("ordinary data");
            assert!(observation.instance.is_none(), "case {case}");
            assert!(
                observation.into_ordinary() == (PID, IMAGE.to_owned()),
                "case {case}"
            );
        }
    }

    #[test]
    fn a_zero_id_or_empty_image_is_kept_without_evidence() {
        for (pid, image) in [(0, IMAGE), (PID, "")] {
            let mut start = Start::named(X64);
            start.pid = Field::new(&pid.to_le_bytes());
            start.image = Field::text(image);
            let observation = start.capture(2).expect("ordinary data");
            assert!(observation.instance.is_none());
            assert!(observation.into_ordinary() == (pid, image.to_owned()));
        }
    }

    /// What a scripted check of a candidate's own process establishes.
    #[derive(Clone, Copy)]
    enum Process {
        Uncertain,
        Refused,
        Unpackaged,
        Named(&'static str),
    }
    use Process::*;

    impl Process {
        fn detail(self, index: &Index) -> Detail<'_> {
            match self {
                Uncertain => Detail::CallerUncertain,
                Refused => Detail::Withheld,
                Unpackaged => Detail::NoPackage,
                Named(package) => {
                    let identity = Identity {
                        source: Source::Startup,
                        outcome: Outcome::Present(name(package)),
                    };
                    Detail::Found(index.find(&identity).finding)
                }
            }
        }
    }

    /// The candidate that matches an unchanged `Start`.
    fn candidate(process: Process) -> Candidate<Process> {
        Candidate {
            pid: PID,
            sequence: SEQUENCE,
            created: CREATED,
            image: IMAGE.to_owned(),
            process,
        }
    }

    /// The searches, clock reads and process checks of one decision. A gate
    /// with a usable pass reads its clock once on each side of a check.
    type Calls = [usize; 3];
    const NOTHING: Calls = [0, 0, 0];
    const SEARCHED: Calls = [1, 0, 0];
    const CHECKED: Calls = [1, 2, 1];

    /// A gate of age limit 10 whose clock reads `tick` and counts its reads.
    struct Rig {
        gate: Gate<Box<dyn FnMut() -> Option<u64>>>,
        signal: Signal,
        tick: Rc<Cell<u64>>,
        reads: Rc<Cell<usize>>,
    }

    impl Rig {
        fn empty() -> Self {
            let (tick, reads) = (Rc::new(Cell::new(100)), Rc::new(Cell::new(0)));
            let clock: Box<dyn FnMut() -> Option<u64>> = {
                let (tick, reads) = (tick.clone(), reads.clone());
                Box::new(move || {
                    reads.set(reads.get() + 1);
                    Some(tick.get())
                })
            };
            let (gate, signal) = Gate::new(10, clock).expect("a positive limit");
            Self {
                gate,
                signal,
                tick,
                reads,
            }
        }

        fn versioned(listed: &[(&str, Option<Version>)]) -> Self {
            let names: Vec<Vec<u16>> = listed
                .iter()
                .map(|(name, _)| name.encode_utf16().collect())
                .collect();
            let rows: Vec<Row> = listed
                .iter()
                .zip(&names)
                .map(|((_, version), name)| Row {
                    full_name: Some(name),
                    version: *version,
                    flags: [Some(false); 4],
                })
                .collect();
            let mut rig = Self::empty();
            let index = Index::new(Pass::Finished, &rows);
            assert_eq!(rig.gate.refresh(|| Some(index)), Ok(()));
            rig
        }

        fn listing(names: &[&str]) -> Self {
            let listed: Vec<_> = names.iter().map(|name| (*name, None)).collect();
            Self::versioned(&listed)
        }

        /// Decides on `observation`, with `during` run after the process check
        /// has its provisional answer. Requires the ordinary data unchanged.
        fn decide_during(
            &mut self,
            observation: Observation,
            candidate: Option<Candidate<Process>>,
            during: impl FnOnce(),
        ) -> (Option<Package>, Calls) {
            let (pid, image) = (observation.pid, observation.image.clone());
            let (mut searches, mut checks) = (0, 0);
            self.reads.set(0);
            let decision = decide(
                observation,
                |wanted| {
                    assert_eq!(wanted, pid);
                    searches += 1;
                    candidate
                },
                &mut self.gate,
                |process, index| {
                    checks += 1;
                    let detail = process.detail(index);
                    during();
                    detail
                },
            );
            assert!(decision.pid == pid && decision.image == image);
            (decision.package, [searches, self.reads.get(), checks])
        }

        fn decide(
            &mut self,
            observation: Observation,
            candidate: Option<Candidate<Process>>,
        ) -> (Option<Package>, Calls) {
            self.decide_during(observation, candidate, || {})
        }

        /// Requires that a matching candidate is verified as `X64`.
        fn assert_usable(&mut self) {
            let (package, calls) =
                self.decide(Start::named(X64).complete(), Some(candidate(Named(X64))));
            assert!(kind(&package) == Some(X64));
            assert_eq!(calls, CHECKED);
        }
    }

    /// The verified name in `package`, or an empty string for no package.
    fn kind(package: &Option<Package>) -> Option<&str> {
        package.as_ref().map(|package| match package {
            Package::Verified(evidence) => evidence.full_name.as_str(),
            Package::NoPackage => "",
        })
    }

    #[test]
    fn no_evidence_or_candidate_never_reaches_the_gate() {
        let mut rig = Rig::listing(&[X64]);
        let bare = Start::version(3).capture(2).expect("ordinary data");
        let (package, calls) = rig.decide(bare, Some(candidate(Named(X64))));
        assert!(package.is_none());
        assert_eq!(calls, NOTHING);
        let (package, calls) = rig.decide(Start::named(X64).complete(), None);
        assert!(package.is_none());
        assert_eq!(calls, SEARCHED);
        rig.assert_usable();
    }

    #[test]
    fn a_candidate_that_differs_in_any_way_never_reaches_the_gate() {
        let mut rig = Rig::listing(&[X64]);
        let changes: [fn(&mut Candidate<Process>); 9] = [
            |candidate| candidate.pid += 1,
            |candidate| candidate.sequence += 1,
            // A reused ID with the same image and time, where only the high
            // half of the sequence differs.
            |candidate| candidate.sequence ^= 1 << 32,
            |candidate| candidate.sequence ^= 1 << 63,
            |candidate| candidate.created += 1,
            |candidate| candidate.created ^= 1 << 32,
            |candidate| candidate.image.push('x'),
            |candidate| candidate.image.make_ascii_uppercase(),
            |candidate| candidate.image.clear(),
        ];
        for (case, change) in changes.into_iter().enumerate() {
            let mut other = candidate(Named(X64));
            change(&mut other);
            let (package, calls) = rig.decide(Start::named(X64).complete(), Some(other));
            assert!(package.is_none(), "case {case}");
            assert_eq!(calls, SEARCHED, "case {case}");
        }
        rig.assert_usable();
    }

    #[test]
    fn only_an_event_and_final_answer_that_agree_give_a_package() {
        // What the event claims, the candidate's process, the pass and the
        // result. An empty string is an empty claim or no package.
        let cases: [(&str, Process, &[&str], Option<&str>); 13] = [
            (X64, Named(X64), &[X86, X64, NEWER], Some(X64)),
            // Case alone is no conflict. The pass's own spelling is kept.
            (X64_UPPER, Named(X64), &[X64], Some(X64)),
            (X64, Named(X64), &[X64_UPPER], Some(X64_UPPER)),
            ("", Unpackaged, &[X64], Some("")),
            // Each is listed once, but they are not the same package.
            (X64, Named(X86), &[X64, X86], None),
            (X64, Named(NEWER), &[X64, NEWER], None),
            (X64, Named(X64), &[X64, X64_UPPER], None),
            (X64, Named(X64), &[X86], None),
            // An empty field is not an explicit answer, nor the reverse.
            ("", Named(X64), &[X64], None),
            ("", Named(X64), &[], None),
            (X64, Unpackaged, &[X64], None),
            (X64, Refused, &[X64], None),
            ("", Refused, &[X64], None),
        ];
        for (case, (claimed, process, listed, expected)) in cases.into_iter().enumerate() {
            let start = if claimed.is_empty() {
                Start::new(Outcome::EmptyEvent)
            } else {
                Start::named(claimed)
            };
            let mut rig = Rig::listing(listed);
            let (package, calls) = rig.decide(start.complete(), Some(candidate(process)));
            assert!(kind(&package) == expected, "case {case}");
            assert_eq!(calls, CHECKED, "case {case}");
        }
    }

    #[test]
    fn the_event_never_changes_the_version_check() {
        for (listed, expected) in [
            (Some([1, 2, 3, 4]), VersionCheck::Agrees([1, 2, 3, 4])),
            // The event's name holds the other version, which is no help.
            (Some([1, 2, 3, 5]), VersionCheck::Conflict),
            (None, VersionCheck::Missing),
        ] {
            let mut rig = Rig::versioned(&[(X64, listed)]);
            let (package, _) =
                rig.decide(Start::named(X64).complete(), Some(candidate(Named(X64))));
            let Some(Package::Verified(evidence)) = package else {
                panic!("not verified");
            };
            assert!(evidence.version == expected);
            assert!(evidence.flags == [Some(false); 4]);
        }
    }

    #[test]
    fn an_unusable_gate_gives_no_package() {
        type Change = fn(&mut Rig);
        // How the gate becomes unusable before the decision, and its calls.
        let before: [(Change, Calls); 4] = [
            (|rig| *rig = Rig::empty(), SEARCHED),
            (|rig| rig.signal.stop(), SEARCHED),
            (|rig| rig.signal.change(), [1, 1, 0]),
            (|rig| rig.tick.set(110), [1, 1, 0]),
        ];
        for (case, (change, expected)) in before.into_iter().enumerate() {
            let mut rig = Rig::listing(&[X64]);
            change(&mut rig);
            let (package, calls) =
                rig.decide(Start::named(X64).complete(), Some(candidate(Named(X64))));
            assert!(package.is_none(), "case {case}");
            assert_eq!(calls, expected, "case {case}");
        }
    }

    #[test]
    fn a_provisional_answer_can_still_be_withdrawn() {
        type Event = fn(&Signal, &Cell<u64>);
        // What happens during the check. A stopped gate reads no clock after.
        let during: [(Event, Calls); 3] = [
            (|signal, _| signal.change(), CHECKED),
            (|_, tick| tick.set(110), CHECKED),
            (|signal, _| signal.stop(), [1, 1, 1]),
        ];
        for (claimed, process) in [
            (Outcome::Present as fn(_) -> _, Named(X64)),
            (|_| Outcome::EmptyEvent, Unpackaged),
        ] {
            for (case, (event, expected)) in during.into_iter().enumerate() {
                let mut rig = Rig::listing(&[X64]);
                let (signal, tick) = (rig.signal.clone(), rig.tick.clone());
                let (package, calls) = rig.decide_during(
                    Start::new(claimed(name(X64))).complete(),
                    Some(candidate(process)),
                    || event(&signal, &tick),
                );
                assert!(package.is_none(), "case {case}");
                assert_eq!(calls, expected, "case {case}");
            }
        }
    }

    #[test]
    fn an_uncertain_caller_gives_no_package_then_or_later() {
        let mut rig = Rig::listing(&[X64]);
        for (process, expected) in [(Uncertain, [1, 1, 1]), (Named(X64), SEARCHED)] {
            let (package, calls) =
                rig.decide(Start::named(X64).complete(), Some(candidate(process)));
            assert!(package.is_none());
            assert_eq!(calls, expected);
        }
    }

    #[test]
    fn repeated_starts_of_one_image_share_nothing() {
        let mut rig = Rig::listing(&[X64, NEWER]);
        // One ID and image throughout, with a different instance each time.
        let starts = [
            (Start::named(X64), Named(X64), Some(X64)),
            (Start::new(Outcome::Invalid), Named(X64), None),
            (Start::named(NEWER), Named(NEWER), Some(NEWER)),
            (Start::named(X64), Refused, None),
            (Start::new(Outcome::EmptyEvent), Unpackaged, Some("")),
            (Start::named(X64), Named(NEWER), None),
            (Start::named(X64), Named(X64), Some(X64)),
        ];
        // All are captured first, so each outlives its event and the next.
        let observed: Vec<_> = (SEQUENCE..)
            .zip(starts)
            .map(|(sequence, (mut start, process, expected))| {
                start.sequence = Field::number(sequence);
                let candidate = Candidate {
                    sequence,
                    ..candidate(process)
                };
                let observation = start.capture(READS.len()).expect("ordinary data");
                (observation, candidate, expected)
            })
            .collect();
        for (case, (observation, candidate, expected)) in observed.into_iter().enumerate() {
            let (package, _) = rig.decide(observation, Some(candidate));
            assert!(kind(&package) == expected, "case {case}");
        }
    }
}

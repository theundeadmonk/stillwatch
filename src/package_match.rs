//! Matching one observed package full name against one supplied pass of
//! package records.
//!
//! This module is test-only. The binary declares it behind `#[cfg(test)]`
//! and nothing in the monitor, the commands or the output uses it. It needs
//! only its sibling `package_identity`, so a disposable controller can
//! include both with `#[path]`. It does not enumerate packages.
//!
//! A result describes one observation and one supplied pass only. A unique
//! match does not establish the account, that the package is registered now,
//! which application ran, who owns the executable or its file version. No
//! match does not mean uninstalled or unpackaged. Matching compares full
//! names whole, ignoring ASCII case, and never parses, trims or rewrites
//! them. Types that can hold a name do not implement `Debug`.
//!
//! Separately, while a pass is indexed, Windows decodes the version in each
//! name whose record also listed one, and the entry keeps whether the two
//! are equal. That is a consistency check between copies that may share one
//! source. It never affects matching. Only `Entry::evidence` exposes it, as
//! part of a copy of the whole row.

use super::package_identity::{
    FullName, Identity, Outcome, Source, UNITS, Version, basic_version, full_name,
};
use std::{cmp::Ordering, ops::Deref};

/// Most rows in a usable pass, counting duplicates and unusable rows.
const ROWS: usize = 8192;

/// Whether the supplier reached the end of its list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass {
    Finished,
    Interrupted,
}

/// Framework, bundle, resource and optional, in that order. `None` is a flag
/// the supplier could not read.
pub type Flags = [Option<bool>; 4];

/// One supplied record. The supplier must include records it could not read
/// and must not call a truncated list finished.
pub struct Row<'a> {
    /// UTF-16 content without a terminator, or `None` if it was unreadable.
    pub full_name: Option<&'a [u16]>,
    /// The version listed beside the name, or `None` if it was unreadable.
    pub version: Option<Version>,
    pub flags: Flags,
}

/// One validated record, with the list's own spelling and flags.
pub struct Entry {
    pub full_name: FullName,
    pub flags: Flags,
    version: VersionCheck,
}

/// An owned copy of one entry, so that its version check never goes anywhere
/// without the name and flags from the same row. The name is opaque: any
/// version text in it does not stand in for a missing number.
pub struct Evidence {
    pub full_name: String,
    pub flags: Flags,
    pub version: VersionCheck,
}

/// How a record's listed version compares with the one in its own name. Only
/// agreement keeps a number, so this does not implement `Debug` either.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VersionCheck {
    /// The record had no readable version.
    Missing,
    /// Windows did not decode the name's version.
    DecodeFailed,
    /// At least one component differs.
    Conflict,
    Agrees(Version),
}

impl VersionCheck {
    /// Runs `decode` only if there is a listed version to compare.
    fn new(listed: Option<Version>, decode: impl FnOnce() -> Option<Version>) -> Self {
        let Some(listed) = listed else {
            return Self::Missing;
        };
        match decode() {
            None => Self::DecodeFailed,
            Some(decoded) if decoded == listed => Self::Agrees(listed),
            Some(_) => Self::Conflict,
        }
    }
}

impl Entry {
    /// Copies a supplied name with a terminator, validates it as an observed
    /// one would be and checks `version` against that same copy. `None` only
    /// if the name is unusable.
    fn new(name: &[u16], version: Option<Version>, flags: Flags) -> Option<Self> {
        if !bounded_ascii(name) {
            return None;
        }
        let mut field = [0; UNITS];
        field[..name.len()].copy_from_slice(name);
        // An invalid name returns here, before any decoding.
        let full_name = full_name(&field[..=name.len()])?;
        Some(Self {
            full_name,
            flags,
            version: VersionCheck::new(version, || basic_version(&field)),
        })
    }

    /// Copies the row for `Gate::correlate`, without decoding it again.
    pub(super) fn evidence(&self) -> Evidence {
        Evidence {
            full_name: self.full_name.as_str().to_owned(),
            flags: self.flags,
            version: self.version,
        }
    }
}

/// One pass, sorted by full name, or `None` if it cannot establish
/// membership.
pub struct Index(Option<Vec<Entry>>);

/// One observation's result, paired with where the identity was read.
pub struct Match<'a> {
    pub source: Source,
    pub finding: Finding<'a>,
}

/// The first four carry over an observation without a name. The rest are
/// about the supplied pass.
pub enum Finding<'a> {
    NoPackage,
    EmptyEvent,
    Unavailable,
    /// The observation was invalid, or its name is not ASCII.
    Invalid,
    /// The pass was interrupted, too long or held an unusable name.
    Incomplete,
    /// No record in the finished pass has this name.
    NotListed,
    /// Two or more records have this name, whatever their flags.
    Ambiguous,
    /// Exactly one record has this name. Its flags may still be unknown.
    Unique(&'a Entry),
}

impl Index {
    /// Any unusable name makes the whole pass incomplete, as it could hide a
    /// match or a duplicate. An unknown flag or version does not.
    pub fn new(pass: Pass, rows: &[Row]) -> Self {
        if pass == Pass::Interrupted || rows.len() > ROWS {
            return Self(None);
        }
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let entry = row
                .full_name
                .and_then(|name| Entry::new(name, row.version, row.flags));
            let Some(entry) = entry else {
                return Self(None);
            };
            entries.push(entry);
        }
        Self::finished(entries)
    }

    /// Reads one pass record by record, keeping only validated entries.
    /// `advance` reports whether there is a current record, `current` reads
    /// it, and `None` from either is a failure. An unknown flag or version is
    /// not one.
    ///
    /// `None` unless `advance` reports the end after at most `ROWS` records,
    /// all with usable names, so an index from here is never incomplete.
    /// Nothing is read after a failure or past the limit.
    pub fn read<K: Deref<Target = [u16]>>(
        mut advance: impl FnMut() -> Option<bool>,
        mut current: impl FnMut() -> Option<(K, Option<Version>, Flags)>,
    ) -> Option<Self> {
        let mut entries = Vec::new();
        while advance()? {
            if entries.len() == ROWS {
                return None;
            }
            let (name, version, flags) = current()?;
            entries.push(Entry::new(&name, version, flags)?);
        }
        Some(Self::finished(entries))
    }

    /// Sorts the validated entries of a whole pass for lookup.
    fn finished(mut entries: Vec<Entry>) -> Self {
        entries.sort_unstable_by(|a, b| order(a.full_name.as_str(), b.full_name.as_str()));
        Self(Some(entries))
    }

    /// Whether this is a usable pass, even one without records.
    pub(super) fn is_complete(&self) -> bool {
        self.0.is_some()
    }

    /// Whether this is a usable pass with at least one record.
    pub fn has_entries(&self) -> bool {
        self.0.as_ref().is_some_and(|entries| !entries.is_empty())
    }

    /// Whether this is a usable pass with at least one record whose listed
    /// version agrees with its name. For the reader's opt-in check only.
    pub(super) fn has_agreeing_version(&self) -> bool {
        let mut entries = self.0.iter().flatten();
        entries.any(|entry| matches!(entry.version, VersionCheck::Agrees(_)))
    }

    pub fn find(&self, identity: &Identity) -> Match<'_> {
        Match {
            source: identity.source,
            finding: match &identity.outcome {
                Outcome::Present(name) => self.find_name(name.as_str()),
                Outcome::NoPackage => Finding::NoPackage,
                Outcome::EmptyEvent => Finding::EmptyEvent,
                Outcome::Unavailable => Finding::Unavailable,
                Outcome::Invalid => Finding::Invalid,
            },
        }
    }

    fn find_name(&self, name: &str) -> Finding<'_> {
        if !name.is_ascii() {
            return Finding::Invalid;
        }
        let Some(entries) = &self.0 else {
            return Finding::Incomplete;
        };
        let first = entries.partition_point(|entry| order(entry.full_name.as_str(), name).is_lt());
        let mut equal = entries[first..]
            .iter()
            .take_while(|entry| order(entry.full_name.as_str(), name).is_eq());
        match (equal.next(), equal.next()) {
            (None, _) => Finding::NotListed,
            (Some(entry), None) => Finding::Unique(entry),
            (Some(_), Some(_)) => Finding::Ambiguous,
        }
    }
}

/// Orders whole names, ignoring ASCII case.
fn order(a: &str, b: &str) -> Ordering {
    let a = a.bytes().map(|byte| byte.to_ascii_lowercase());
    a.cmp(b.bytes().map(|byte| byte.to_ascii_lowercase()))
}

/// True for at most 127 ASCII units. The length is checked first.
fn bounded_ascii(name: &[u16]) -> bool {
    name.len() < UNITS && name.iter().all(|unit| *unit < 0x80)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const X64: &str = "Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe";
    const X86: &str = "Contoso.Example_1.2.3.4_x86__8wekyb3d8bbwe";
    const NEWER: &str = "Contoso.Example_1.2.3.5_x64__8wekyb3d8bbwe";
    const RESOURCE: &str = "Contoso.Example_1.2.3.4_x64_en-us_8wekyb3d8bbwe";
    const PUBLISHER: &str = "Contoso.Example_1.2.3.4_x64__cw5n1h2txyewy";
    const LOOKALIKE: &str = "Contoso.Example2_1.2.3.4_x64__8wekyb3d8bbwe";

    const MAIN: Flags = [Some(false); 4];
    const UNKNOWN: Flags = [None; 4];

    fn units(name: &str) -> Vec<u16> {
        name.encode_utf16().collect()
    }

    fn index_flags(pass: Pass, supplied: &[(Option<Vec<u16>>, Flags)]) -> Index {
        let rows: Vec<Row> = supplied
            .iter()
            .map(|(name, flags)| Row {
                full_name: name.as_deref(),
                version: None,
                flags: *flags,
            })
            .collect();
        Index::new(pass, &rows)
    }

    fn index(pass: Pass, names: &[&str]) -> Index {
        let supplied: Vec<_> = names.iter().map(|name| (Some(units(name)), MAIN)).collect();
        index_flags(pass, &supplied)
    }

    /// An observed name, accepted by the reader's own validation.
    fn present(source: Source, name: &str) -> Identity {
        let field: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let name = full_name(&field).expect("a valid generated name");
        Identity {
            source,
            outcome: Outcome::Present(name),
        }
    }

    /// A finding without its entry, so failed assertions print no names.
    fn kind(finding: &Finding) -> &'static str {
        match finding {
            Finding::NoPackage => "no package",
            Finding::EmptyEvent => "empty event",
            Finding::Unavailable => "unavailable",
            Finding::Invalid => "invalid",
            Finding::Incomplete => "incomplete",
            Finding::NotListed => "not listed",
            Finding::Ambiguous => "ambiguous",
            Finding::Unique(_) => "unique",
        }
    }

    /// Looks `name` up from both sources, which must agree.
    fn find<'a>(index: &'a Index, name: &str) -> Finding<'a> {
        let startup = index.find(&present(Source::Startup, name));
        let event = index.find(&present(Source::Event, name));
        assert_eq!(startup.source, Source::Startup);
        assert_eq!(event.source, Source::Event);
        assert_eq!(kind(&startup.finding), kind(&event.finding));
        event.finding
    }

    fn found(index: &Index, name: &str) -> &'static str {
        kind(&find(index, name))
    }

    /// The spelling and flags of a unique match.
    fn unique<'a>(index: &'a Index, name: &str) -> Option<(&'a str, Flags)> {
        checked(index, name).map(|(name, _, flags)| (name, flags))
    }

    /// A generated record: its name, listed version and flags.
    type Listed<'a> = (&'a str, Option<Version>, Flags);

    /// The same finished pass from each constructor.
    fn versioned(rows: &[Listed]) -> [Index; 2] {
        let names: Vec<_> = rows.iter().map(|(name, ..)| units(name)).collect();
        let supplied: Vec<Row> = rows
            .iter()
            .zip(&names)
            .map(|(&(_, version, flags), name)| Row {
                full_name: Some(name),
                version,
                flags,
            })
            .collect();
        let taken = Cell::new(0);
        let read = Index::read(
            || Some(taken.get() < rows.len()),
            || {
                let (name, version, flags) = rows[taken.replace(taken.get() + 1)];
                Some((units(name), version, flags))
            },
        );
        [
            Index::new(Pass::Finished, &supplied),
            read.expect("a clean pass"),
        ]
    }

    /// The spelling, version check and flags of a unique match.
    fn checked<'a>(index: &'a Index, name: &str) -> Option<(&'a str, VersionCheck, Flags)> {
        match find(index, name) {
            Finding::Unique(entry) => Some((entry.full_name.as_str(), entry.version, entry.flags)),
            _ => None,
        }
    }

    /// A valid name of 127 units, the most accepted.
    fn longest() -> String {
        let name = format!(
            "Contoso.{}_65535.65535.65535.65535_neutral_{}_8wekyb3d8bbwe",
            "a".repeat(42),
            "r".repeat(30)
        );
        assert_eq!(name.len(), 127);
        name
    }

    /// One position of a generated listing for `Index::read`.
    enum Step {
        Record(Vec<u16>, Flags),
        /// Reading the record here fails.
        NoCurrent,
        /// Moving here fails.
        NoAdvance,
    }

    fn records(names: &[&str]) -> Vec<Step> {
        names
            .iter()
            .map(|name| Step::Record(units(name), MAIN))
            .collect()
    }

    /// Reads `steps` and returns how often `advance` and `current` ran.
    fn read(steps: &[Step]) -> (Option<Index>, usize, usize) {
        let (advanced, taken) = (Cell::new(0), Cell::new(0));
        let index = Index::read(
            || {
                advanced.set(advanced.get() + 1);
                match steps.get(taken.get()) {
                    None => Some(false),
                    Some(Step::NoAdvance) => None,
                    Some(_) => Some(true),
                }
            },
            || {
                let step = &steps[taken.replace(taken.get() + 1)];
                match step {
                    Step::Record(name, flags) => Some((name.as_slice(), None, *flags)),
                    _ => None,
                }
            },
        );
        (index, advanced.get(), taken.get())
    }

    #[test]
    fn a_read_pass_finds_what_a_supplied_one_does() {
        let upper = X64.to_ascii_uppercase();
        let mixed = [Some(true), None, Some(true), Some(false)];
        // Each listing, then what it holds for X64, X86 and NEWER.
        let cases: [(&[(&str, Flags)], _); 4] = [
            (&[], ["not listed"; 3]),
            (&[(X64, mixed)], ["unique", "not listed", "not listed"]),
            (
                &[(X86, UNKNOWN), (&upper, mixed), (NEWER, [Some(true); 4])],
                ["unique"; 3],
            ),
            (
                &[(X64, MAIN), (NEWER, mixed), (&upper, MAIN)],
                ["ambiguous", "not listed", "unique"],
            ),
        ];
        for (rows, expected) in cases {
            let steps: Vec<Step> = rows
                .iter()
                .map(|(name, flags)| Step::Record(units(name), *flags))
                .collect();
            let supplied: Vec<_> = rows
                .iter()
                .map(|(name, flags)| (Some(units(name)), *flags))
                .collect();
            let supplied = index_flags(Pass::Finished, &supplied);
            let (index, advanced, taken) = read(&steps);
            let index = index.expect("a clean pass");
            assert_eq!((advanced, taken), (rows.len() + 1, rows.len()));
            assert_eq!(index.has_entries(), !rows.is_empty());
            for (name, expected) in [X64, X86, NEWER].into_iter().zip(expected) {
                assert_eq!(found(&index, name), expected);
                assert_eq!(found(&supplied, name), expected);
                assert!(unique(&index, name) == unique(&supplied, name));
            }
        }
    }

    #[test]
    fn a_failed_read_leaves_no_index_and_stops_at_once() {
        for prefix in [&[][..], &[X64], &[X86, X64]] {
            for (failure, reads) in [
                (Step::NoAdvance, 0),
                (Step::NoCurrent, 1),
                (Step::Record(Vec::new(), MAIN), 1),
                (Step::Record(units("Contoso.Example_1.2.3.4_x64"), MAIN), 1),
                (Step::Record(vec![u16::from(b'a'); UNITS], MAIN), 1),
            ] {
                let mut steps = records(prefix);
                steps.push(failure);
                steps.extend(records(&[NEWER]));
                let (index, advanced, taken) = read(&steps);
                assert!(index.is_none());
                assert_eq!((advanced, taken), (prefix.len() + 1, prefix.len() + reads));
            }
        }
    }

    #[test]
    fn a_full_read_needs_the_end_right_after_it() {
        // Repeats count towards the limit too.
        let mut steps = records(&[X64; ROWS]);
        let (index, advanced, taken) = read(&steps);
        assert_eq!(index.map(|i| found(&i, X64)), Some("ambiguous"));
        assert_eq!((advanced, taken), (ROWS + 1, ROWS));
        for extra in [Step::Record(units(X86), MAIN), Step::NoAdvance] {
            steps.push(extra);
            let (index, advanced, taken) = read(&steps);
            assert!(index.is_none());
            assert_eq!((advanced, taken), (ROWS + 1, ROWS));
            steps.pop();
        }
    }

    #[test]
    fn a_read_pass_keeps_nothing_from_an_earlier_one() {
        let first = read(&records(&[X64])).0.expect("a clean pass");
        let second = read(&records(&[NEWER])).0.expect("a clean pass");
        assert_eq!(found(&second, X64), "not listed");
        assert_eq!(found(&second, NEWER), "unique");
        assert!(read(&[Step::NoAdvance]).0.is_none());
        // The caller's old index still answers from its own pass.
        assert_eq!(found(&first, X64), "unique");
    }

    #[test]
    fn observations_without_a_name_are_preserved_on_any_pass() {
        for pass in [Pass::Finished, Pass::Interrupted] {
            let index = index(pass, &[X64]);
            for source in [Source::Startup, Source::Event] {
                for (outcome, expected) in [
                    (Outcome::NoPackage, "no package"),
                    (Outcome::EmptyEvent, "empty event"),
                    (Outcome::Unavailable, "unavailable"),
                    (Outcome::Invalid, "invalid"),
                ] {
                    let result = index.find(&Identity { source, outcome });
                    assert_eq!(result.source, source);
                    assert_eq!(kind(&result.finding), expected);
                }
            }
        }
    }

    #[test]
    fn only_the_whole_name_matches() {
        let names = [X64, X86, NEWER, RESOURCE, PUBLISHER, LOOKALIKE];
        let all = index(Pass::Finished, &names);
        for name in names {
            assert!(unique(&all, name) == Some((name, MAIN)));
            // Without its own record, no near match stands in for it. This
            // covers a package updated before or after the pass.
            let others: Vec<&str> = names.into_iter().filter(|other| *other != name).collect();
            assert_eq!(found(&index(Pass::Finished, &others), name), "not listed");
        }
    }

    #[test]
    fn case_is_ignored_and_the_listed_spelling_is_kept() {
        let upper = X64.to_ascii_uppercase();
        for (listed, observed) in [(X64, upper.as_str()), (upper.as_str(), X64)] {
            let index = index(Pass::Finished, &[X86, listed, NEWER]);
            assert!(unique(&index, observed) == Some((listed, MAIN)));
        }
    }

    #[test]
    fn equal_version_numbers_in_another_spelling_do_not_match() {
        let zero = "Contoso.Example_01.2.3.4_x64__8wekyb3d8bbwe";
        let canonical = index(Pass::Finished, &[X64]);
        assert_eq!(kind(&canonical.find_name(zero)), "not listed");
        // Windows may or may not accept this spelling in a list.
        let index = index(Pass::Finished, &[zero]);
        if Entry::new(&units(zero), None, MAIN).is_some() {
            assert!(unique(&index, zero) == Some((zero, MAIN)));
            assert_eq!(found(&index, X64), "not listed");
            // Nor do equal numbers merge the two when both are listed.
            let version = Some([1, 2, 3, 4]);
            for index in versioned(&[(zero, version, MAIN), (X64, version, UNKNOWN)]) {
                assert!(unique(&index, zero) == Some((zero, MAIN)));
                assert!(unique(&index, X64) == Some((X64, UNKNOWN)));
            }
        } else {
            assert_eq!(found(&index, X64), "incomplete");
        }
    }

    #[test]
    fn an_empty_pass_lists_nothing_and_an_interrupted_one_decides_nothing() {
        assert_eq!(found(&index(Pass::Finished, &[]), X64), "not listed");
        for names in [&[][..], &[X64], &[X86], &[X64, X64]] {
            assert_eq!(found(&index(Pass::Interrupted, names), X64), "incomplete");
        }
    }

    #[test]
    fn flags_are_kept_as_supplied() {
        for flags in [
            MAIN,
            UNKNOWN,
            [Some(true), Some(false), Some(false), Some(false)],
            [Some(false), None, Some(true), Some(false)],
            [Some(true); 4],
        ] {
            let supplied = [(Some(units(X86)), MAIN), (Some(units(X64)), flags)];
            let index = index_flags(Pass::Finished, &supplied);
            assert!(unique(&index, X64) == Some((X64, flags)));
        }
    }

    #[test]
    fn only_equal_versions_keep_a_number() {
        let named = |version: &str| format!("Contoso.Example_{version}_x64__8wekyb3d8bbwe");
        for (name, version) in [
            (named("0.0.0.0"), [0; 4]),
            (named("1.2.32768.65535"), [1, 2, 32768, 65535]),
            (longest(), [u16::MAX; 4]),
        ] {
            let mut cases = vec![
                (Some(version), VersionCheck::Agrees(version)),
                (None, VersionCheck::Missing),
            ];
            for component in 0..4 {
                let mut other = version;
                other[component] ^= 1;
                cases.push((Some(other), VersionCheck::Conflict));
            }
            for (listed, expected) in cases {
                for index in versioned(&[(&name, listed, UNKNOWN)]) {
                    // The row itself stays, whatever its version.
                    assert!(checked(&index, &name) == Some((name.as_str(), expected, UNKNOWN)));
                    let agrees = expected == VersionCheck::Agrees(version);
                    assert_eq!(index.has_agreeing_version(), agrees);
                }
            }
        }
    }

    #[test]
    fn a_version_is_decoded_only_to_compare_it() {
        let missing = VersionCheck::new(None, || panic!("decoded without a listed version"));
        assert!(missing == VersionCheck::Missing);
        // The listed number does not stand in for a failed decode.
        let failed = VersionCheck::new(Some([1, 2, 3, 4]), || None);
        assert!(failed == VersionCheck::DecodeFailed);
    }

    #[test]
    fn a_copied_row_outlives_its_pass_unchanged() {
        let upper = X64.to_ascii_uppercase();
        let flags = [Some(false), None, Some(true), None];
        for version in [
            VersionCheck::Missing,
            // No generated name produces this one by itself.
            VersionCheck::DecodeFailed,
            VersionCheck::Conflict,
            VersionCheck::Agrees([1, 2, 3, 4]),
        ] {
            let mut entry = Entry::new(&units(&upper), None, flags).expect("a valid name");
            entry.version = version;
            let index = Index::finished(vec![entry]);
            let Finding::Unique(entry) = find(&index, X64) else {
                panic!("not unique");
            };
            let evidence = entry.evidence();
            drop(index);
            assert!(evidence.full_name == upper);
            assert_eq!(evidence.flags, flags);
            assert!(evidence.version == version);
        }
    }

    #[test]
    fn a_version_check_stays_with_its_own_row() {
        let old = [1, 2, 3, 4];
        let resource = RESOURCE.to_ascii_uppercase();
        let mut rows = [
            (X64, Some(old), MAIN, VersionCheck::Agrees(old)),
            (X86, None, UNKNOWN, VersionCheck::Missing),
            // The other row's version.
            (NEWER, Some(old), [Some(true); 4], VersionCheck::Conflict),
            (
                &resource,
                Some(old),
                [Some(false), None, Some(true), None],
                VersionCheck::Agrees(old),
            ),
            (
                LOOKALIKE,
                Some([1, 2, 3, 5]),
                [None, Some(true), None, Some(false)],
                VersionCheck::Conflict,
            ),
        ];
        for _ in 0..2 {
            for _ in 0..rows.len() {
                rows.rotate_left(1);
                let listed = rows.map(|(name, version, flags, _)| (name, version, flags));
                for index in versioned(&listed) {
                    for (name, _, flags, check) in rows {
                        let (upper, lower) = (name.to_ascii_uppercase(), name.to_ascii_lowercase());
                        for observed in [name, &upper, &lower] {
                            assert!(checked(&index, observed) == Some((name, check, flags)));
                        }
                    }
                }
            }
            rows.reverse();
        }
    }

    #[test]
    fn a_failed_version_check_does_not_settle_a_duplicate() {
        let upper = X64.to_ascii_uppercase();
        let good = (X64, Some([1, 2, 3, 4]), MAIN);
        for version in [None, Some([1, 2, 3, 5])] {
            let bad = (upper.as_str(), version, MAIN);
            for rows in [[good, bad], [bad, good]] {
                for index in versioned(&rows) {
                    assert_eq!(found(&index, X64), "ambiguous");
                }
            }
        }
        // A failed decode, which no generated name produces by itself.
        for undecoded in [0, 1] {
            let mut entries = [X64, &upper].map(|name| {
                Entry::new(&units(name), Some([1, 2, 3, 4]), MAIN).expect("a valid name")
            });
            entries[undecoded].version = VersionCheck::DecodeFailed;
            assert_eq!(found(&Index::finished(entries.into()), X64), "ambiguous");
        }
    }

    #[test]
    fn a_replacement_pass_keeps_no_earlier_version() {
        let version = Some([1, 2, 3, 4]);
        let first = versioned(&[(X64, version, MAIN), (X86, version, MAIN)]);
        let second = versioned(&[(X86, None, MAIN), (NEWER, version, MAIN)]);
        for (first, second) in first.iter().zip(&second) {
            let agrees = VersionCheck::Agrees([1, 2, 3, 4]);
            assert!(checked(first, X86) == Some((X86, agrees, MAIN)));
            assert_eq!(found(second, X64), "not listed");
            assert!(checked(second, X86) == Some((X86, VersionCheck::Missing, MAIN)));
        }
    }

    #[test]
    fn repeated_names_are_ambiguous_in_any_order() {
        let upper = X64.to_ascii_uppercase();
        let copies = [
            (Some(units(X64)), MAIN),
            (Some(units(&upper)), [Some(true); 4]),
            (Some(units(X64)), UNKNOWN),
        ];
        let other = (Some(units(X86)), MAIN);
        for order in [[0, 1, 2], [1, 2, 0], [2, 1, 0]] {
            for count in [2, 3] {
                for position in 0..=count {
                    let mut supplied: Vec<_> =
                        order[..count].iter().map(|&i| copies[i].clone()).collect();
                    supplied.insert(position, other.clone());
                    let index = index_flags(Pass::Finished, &supplied);
                    assert_eq!(found(&index, X64), "ambiguous");
                    assert_eq!(found(&index, X86), "unique");
                    assert_eq!(found(&index, NEWER), "not listed");
                }
            }
        }
        // An exact repeat, flags included.
        assert_eq!(found(&index(Pass::Finished, &[X64, X64]), X64), "ambiguous");
    }

    #[test]
    fn one_unusable_name_makes_the_pass_incomplete() {
        let with = |position: usize, unit: u16| {
            let mut name = units(X86);
            name[position] = unit;
            Some(name)
        };
        let cases = [
            None,
            Some(Vec::new()),
            Some(units(X86).into_iter().chain([0]).collect()),
            with(3, 0),
            with(3, 0xD800),
            with(3, 0xE9),
            with(3, u16::from(b' ')),
            Some(units("Contoso.Example_1.2.3.4_x64")),
            Some(units("Contoso.Example_8wekyb3d8bbwe")),
        ];
        for (number, bad) in cases.into_iter().enumerate() {
            let hit = (Some(units(X64)), MAIN);
            for supplied in [
                [hit.clone(), (bad.clone(), MAIN)],
                [(bad.clone(), MAIN), hit.clone()],
            ] {
                let index = index_flags(Pass::Finished, &supplied);
                assert_eq!(found(&index, X64), "incomplete", "case {number}");
                assert_eq!(found(&index, NEWER), "incomplete", "case {number}");
            }
        }
    }

    #[test]
    fn names_are_bounded_and_ascii_whatever_windows_accepts() {
        let longest = longest();
        let fits = index(Pass::Finished, &[&longest]);
        assert!(unique(&fits, &longest) == Some((longest.as_str(), MAIN)));
        let over = index(Pass::Finished, &[&format!("{longest}e")]);
        assert_eq!(found(&over, &longest), "incomplete");

        // The matcher's own rules, before Windows sees a name.
        let a = u16::from(b'a');
        assert!(bounded_ascii(&[a; 127]));
        assert!(!bounded_ascii(&[a; 128]));
        for bad in [0x80, 0xE9, 0xD800] {
            assert!(!bounded_ascii(&[a, bad]));
        }
        // The Kelvin sign, which Unicode folding would turn into k.
        for pass in [Pass::Finished, Pass::Interrupted] {
            let index = index(pass, &[X64]);
            let kelvin = X64.replace('k', "\u{212A}");
            assert_eq!(kind(&index.find_name(&kelvin)), "invalid");
        }
    }

    #[test]
    fn a_full_pass_is_usable_and_one_more_row_is_not() {
        let names: Vec<String> = (0..ROWS)
            .map(|i| format!("Contoso.App{i}_1.0.0.0_x64__8wekyb3d8bbwe"))
            .collect();
        let mut supplied: Vec<_> = names.iter().map(|n| (Some(units(n)), MAIN)).collect();
        let (first, last) = (names[0].as_str(), names[ROWS - 1].as_str());

        let full = index_flags(Pass::Finished, &supplied);
        assert!(unique(&full, first) == Some((first, MAIN)));
        assert!(unique(&full, last) == Some((last, MAIN)));
        assert_eq!(found(&full, X64), "not listed");

        // The last row within the limit still counts.
        supplied[ROWS - 1].0 = Some(units(first));
        let repeated = index_flags(Pass::Finished, &supplied);
        assert_eq!(found(&repeated, first), "ambiguous");
        assert_eq!(found(&repeated, &names[1]), "unique");
        assert_eq!(found(&repeated, last), "not listed");

        // One row over, with a repeat already within the limit.
        for extra in [Some(units(first)), None] {
            supplied.push((extra, MAIN));
            let over = index_flags(Pass::Finished, &supplied);
            for name in [first, &names[1], X64] {
                assert_eq!(found(&over, name), "incomplete");
            }
            supplied.pop();
        }

        // Back within the limit, but the last name is unusable.
        supplied[ROWS - 1].0 = None;
        let unusable = index_flags(Pass::Finished, &supplied);
        assert_eq!(found(&unusable, first), "incomplete");
    }

    #[test]
    fn lookups_agree_with_a_linear_count() {
        // Separators sort between or around letters, so an ordering that
        // folds case inconsistently would misplace some of these.
        let names: Vec<String> = ["A", "a.B", "A-b", "AB", "Z", "z.1", "Z-1", "z1"]
            .iter()
            .flat_map(|app| {
                [
                    "1.0.0.0_x64_",
                    "1.0.0.0_X86_",
                    "10.0.0.0_x64_",
                    "1.0.0.0_x64_En",
                ]
                .map(|rest| format!("Contoso.{app}_{rest}_8wekyb3d8bbwe"))
            })
            .collect();
        // Zero to three copies of each, in alternating case.
        let mut listed = Vec::new();
        for (i, name) in names.iter().enumerate() {
            for copy in 0..(i + i / 4) % 4 {
                listed.push(match copy % 2 {
                    0 => name.clone(),
                    _ => name.to_ascii_uppercase(),
                });
            }
        }
        for _ in 0..listed.len() {
            listed.rotate_left(1);
            let borrowed: Vec<&str> = listed.iter().map(String::as_str).collect();
            let index = index(Pass::Finished, &borrowed);
            for name in &names {
                let equal = |other: &&String| other.eq_ignore_ascii_case(name);
                let expected = match listed.iter().filter(equal).count() {
                    0 => "not listed",
                    1 => "unique",
                    _ => "ambiguous",
                };
                assert_eq!(found(&index, &name.to_ascii_lowercase()), expected);
                if expected == "unique" {
                    let spelling = listed.iter().find(equal).map(String::as_str);
                    assert!(unique(&index, name).map(|(name, _)| name) == spelling);
                }
            }
        }
    }

    #[test]
    fn nothing_carries_over_between_observations() {
        let index = index(Pass::Finished, &[X64, X86, X86]);
        let empty = |outcome| Identity {
            source: Source::Event,
            outcome,
        };
        let sequence = [
            (present(Source::Event, X64), "unique"),
            (empty(Outcome::Unavailable), "unavailable"),
            (present(Source::Startup, X86), "ambiguous"),
            (empty(Outcome::EmptyEvent), "empty event"),
            (present(Source::Event, NEWER), "not listed"),
            (empty(Outcome::Invalid), "invalid"),
        ];
        for _ in 0..2 {
            for (identity, expected) in &sequence {
                assert_eq!(kind(&index.find(identity).finding), *expected);
            }
        }
    }
}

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
//! match does not mean uninstalled or unpackaged. Full names are compared
//! whole, ignoring ASCII case, and never parsed, trimmed or rewritten. Types
//! that can hold a name do not implement `Debug`.

use super::package_identity::{FullName, Identity, Outcome, Source, UNITS, full_name};
use std::cmp::Ordering;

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
    pub flags: Flags,
}

/// One validated record, with the list's own spelling and flags.
pub struct Entry {
    pub full_name: FullName,
    pub flags: Flags,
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
    /// match or a duplicate. An unknown flag does not.
    pub fn new(pass: Pass, rows: &[Row]) -> Self {
        if pass == Pass::Interrupted || rows.len() > ROWS {
            return Self(None);
        }
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let Some(full_name) = row.full_name.and_then(listed_name) else {
                return Self(None);
            };
            entries.push(Entry {
                full_name,
                flags: row.flags,
            });
        }
        entries.sort_unstable_by(|a, b| order(a.full_name.as_str(), b.full_name.as_str()));
        Self(Some(entries))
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

/// Copies a supplied name with a terminator and validates it as an observed
/// one would be.
fn listed_name(name: &[u16]) -> Option<FullName> {
    if !bounded_ascii(name) {
        return None;
    }
    let mut field = [0; UNITS];
    field[..name.len()].copy_from_slice(name);
    full_name(&field[..=name.len()])
}

/// True for 1 to 127 ASCII units without a NUL. The length is checked first.
fn bounded_ascii(name: &[u16]) -> bool {
    (1..UNITS).contains(&name.len()) && name.iter().all(|unit| (1..0x80).contains(unit))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        match find(index, name) {
            Finding::Unique(entry) => Some((entry.full_name.as_str(), entry.flags)),
            _ => None,
        }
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
        if listed_name(&units(zero)).is_some() {
            assert!(unique(&index, zero) == Some((zero, MAIN)));
            assert_eq!(found(&index, X64), "not listed");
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
            [Some(false), None, Some(true), Some(true)],
            [Some(true); 4],
        ] {
            let supplied = [(Some(units(X86)), MAIN), (Some(units(X64)), flags)];
            let index = index_flags(Pass::Finished, &supplied);
            assert!(unique(&index, X64) == Some((X64, flags)));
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
        let longest = format!(
            "Contoso.{}_65535.65535.65535.65535_neutral_{}_8wekyb3d8bbwe",
            "a".repeat(42),
            "r".repeat(30)
        );
        assert_eq!(longest.len(), 127);
        let fits = index(Pass::Finished, &[&longest]);
        assert!(unique(&fits, &longest) == Some((longest.as_str(), MAIN)));
        let over = index(Pass::Finished, &[&format!("{longest}e")]);
        assert_eq!(found(&over, &longest), "incomplete");

        // The matcher's own rules, before Windows sees a name.
        let a = u16::from(b'a');
        assert!(bounded_ascii(&[a; 127]));
        assert!(!bounded_ascii(&[a; 128]));
        for bad in [&[][..], &[a, 0], &[a, 0x80], &[a, 0xE9], &[a, 0xD800]] {
            assert!(!bounded_ascii(bad));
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

        // The last row within the limit still counts, as a repeat or as an
        // unusable name.
        supplied[ROWS - 1].0 = Some(units(first));
        let repeated = index_flags(Pass::Finished, &supplied);
        assert_eq!(found(&repeated, first), "ambiguous");
        assert_eq!(found(&repeated, &names[1]), "unique");
        assert_eq!(found(&repeated, last), "not listed");
        let repeat = supplied[ROWS - 1].0.replace(Vec::new());
        assert_eq!(
            found(&index_flags(Pass::Finished, &supplied), first),
            "incomplete"
        );

        // One row over, with a repeat already within the limit.
        supplied[ROWS - 1].0 = repeat;
        for extra in [Some(units(first)), None] {
            supplied.push((extra, MAIN));
            let over = index_flags(Pass::Finished, &supplied);
            for name in [first, &names[1], X64] {
                assert_eq!(found(&over, name), "incomplete");
            }
            supplied.pop();
        }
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
        for rotation in 0..listed.len() {
            listed.rotate_left(1);
            if rotation % 2 == 0 {
                listed.reverse();
            }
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

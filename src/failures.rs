//! Sampled stderr warnings for local files that could not be checked, or
//! whose version details could not be read completely.
//!
//! Each reason keeps a total and the time of its last example. No paths are
//! stored, so output and memory stay bounded however many checks fail.

use crate::inspect::Reason;
use std::time::{Duration, Instant};

/// Least time between two examples of the same reason.
pub const EXAMPLE_INTERVAL: Duration = Duration::from_secs(60);
/// Most ASCII bytes of an escaped file name, including the truncation mark.
const MAX_NAME: usize = 160;
const TRUNCATED: &str = "...";

/// Failed and incomplete checks per reason in this session.
#[derive(Default)]
pub struct Failures {
    counts: [u64; Reason::ALL.len()],
    last_example: [Option<Instant>; Reason::ALL.len()],
}

impl Failures {
    /// Counts a check at monotonic time `now`. Returns the reason's
    /// total so far and whether to show this failure as an example: the
    /// first one, then one at least `EXAMPLE_INTERVAL` after the last example.
    pub fn note(&mut self, reason: Reason, now: Instant) -> (u64, bool) {
        let at = reason as usize;
        self.counts[at] = self.counts[at].saturating_add(1);
        let show = self.last_example[at]
            .is_none_or(|last| now.saturating_duration_since(last) >= EXAMPLE_INTERVAL);
        if show {
            self.last_example[at] = Some(now);
        }
        (self.counts[at], show)
    }

    /// A line of failed check totals per reason, then a line with the total
    /// of incomplete version checks, each only if nonzero. `None` if neither.
    pub fn summary(&self) -> Option<String> {
        let totals: Vec<String> = Reason::ALL
            .iter()
            .zip(self.counts)
            .filter(|&(&reason, count)| count > 0 && reason != Reason::Incomplete)
            .map(|(reason, count)| format!("{} = {count}", reason.label()))
            .collect();
        let mut summary = String::new();
        if !totals.is_empty() {
            summary += &format!(
                "Stillwatch: failed checks this session, counted per attempt and not per file: {}.\n",
                totals.join("; ")
            );
        }
        let incomplete = self.counts[Reason::Incomplete as usize];
        if incomplete > 0 {
            summary += &format!(
                "Stillwatch: incomplete version checks this session, with their inventory rows printed, counted per attempt and not per file = {incomplete}.\n"
            );
        }
        (!summary.is_empty()).then_some(summary)
    }
}

/// One warning line for an example failed or incomplete check, in printable ASCII.
pub fn example(pid: u32, path: &str, reason: Reason, count: u64) -> String {
    let name = quoted(path.rsplit(['\\', '/']).next().unwrap_or_default());
    let label = reason.label();
    if reason == Reason::Incomplete {
        format!(
            "Stillwatch couldn't fully check {name} (PID {pid}). {label}. Incomplete version checks so far = {count}. Examples are limited.\n"
        )
    } else {
        format!(
            "Stillwatch couldn't check {name} (PID {pid}). {label}. Failed checks for this reason so far = {count}. Examples are limited.\n"
        )
    }
}

/// Quotes an untrusted file name as printable ASCII, escaping quotes,
/// backslashes and every other character outside printable ASCII, and
/// truncating it to `MAX_NAME` bytes without splitting an escape.
fn quoted(name: &str) -> String {
    if name.is_empty() {
        return "a file without a name".into();
    }
    let mut out = String::from("'");
    // Length of `out` at the last character boundary where the mark still fits.
    let mut fits = out.len();
    for c in name.chars() {
        out.extend(c.escape_default());
        // The closing quote is counted in the limit too.
        if out.len() + TRUNCATED.len() < MAX_NAME {
            fits = out.len();
        }
        if out.len() + 1 > MAX_NAME {
            out.truncate(fits);
            out.push_str(TRUNCATED);
            break;
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn printable(line: &str) -> bool {
        let body = line.strip_suffix('\n').unwrap();
        body.bytes().all(|b| (b' '..=b'~').contains(&b))
    }

    #[test]
    fn shows_first_example_then_one_per_interval_and_reason() {
        let start = Instant::now();
        let mut failures = Failures::default();
        // A burst from different names shares the reason's example slot.
        assert_eq!(failures.note(Reason::AccessDenied, start), (1, true));
        for count in 2..=5 {
            assert_eq!(failures.note(Reason::AccessDenied, start), (count, false));
        }
        // Reasons are independent.
        assert_eq!(failures.note(Reason::Header, start), (1, true));
        let before = start + EXAMPLE_INTERVAL - Duration::from_millis(1);
        assert_eq!(failures.note(Reason::AccessDenied, before), (6, false));
        let at = start + EXAMPLE_INTERVAL;
        assert_eq!(failures.note(Reason::AccessDenied, at), (7, true));
        // The interval restarts from the last example shown.
        let next = at + EXAMPLE_INTERVAL - Duration::from_millis(1);
        assert_eq!(failures.note(Reason::AccessDenied, next), (8, false));
        assert_eq!(failures.note(Reason::Header, before), (2, false));
        assert_eq!(failures.note(Reason::Header, at), (3, true));
        assert_eq!(
            failures.summary().unwrap(),
            "Stillwatch: failed checks this session, counted per attempt and not per file: \
             Windows reported 'access denied' = 8; Unrecognized or incomplete header = 3.\n"
        );
    }

    #[test]
    fn totals_saturate_and_summary_needs_a_failure() {
        let mut failures = Failures::default();
        assert_eq!(failures.summary(), None);
        let now = Instant::now();
        failures.counts[Reason::Unknown as usize] = u64::MAX - 1;
        assert_eq!(failures.note(Reason::Unknown, now), (u64::MAX, true));
        assert_eq!(failures.note(Reason::Unknown, now), (u64::MAX, false));
        let summary = failures.summary().unwrap();
        assert!(summary.ends_with(&format!("Unknown reason = {}.\n", u64::MAX)));
        assert!(printable(&summary));
    }

    #[test]
    fn example_names_only_the_escaped_basename() {
        assert_eq!(
            example(2048, "C:\\tools\\tool.exe", Reason::AccessDenied, 1),
            "Stillwatch couldn't check 'tool.exe' (PID 2048). Windows reported 'access denied'. \
             Failed checks for this reason so far = 1. Examples are limited.\n"
        );
        let line = example(7, "C:/a\\b/it's\\x.exe", Reason::NotFound, 3);
        assert!(line.contains("check 'x.exe' (PID 7). File or path not found. "));
        let line = example(7, "C:\\dir\\", Reason::Unsupported, 1);
        assert!(line.contains("check a file without a name (PID 7)."));
        for (at, reason) in Reason::ALL.into_iter().enumerate() {
            // Totals are indexed by reason in this order.
            assert_eq!(reason as usize, at);
            assert!(printable(&example(u32::MAX, "C:\\a.exe", reason, u64::MAX)));
        }
    }

    #[test]
    fn incomplete_checks_are_labelled_and_totalled_apart_from_failures() {
        assert_eq!(
            example(9, "C:\\tools\\tool.exe", Reason::Incomplete, 2),
            "Stillwatch couldn't fully check 'tool.exe' (PID 9). Version check incomplete \
             (inventory row emitted). Incomplete version checks so far = 2. Examples are limited.\n"
        );
        let now = Instant::now();
        let mut failures = Failures::default();
        assert_eq!(failures.note(Reason::Incomplete, now), (1, true));
        assert_eq!(failures.note(Reason::Incomplete, now), (2, false));
        // Incomplete checks have their own example slot and total.
        assert_eq!(failures.note(Reason::Changed, now), (1, true));
        assert_eq!(
            failures.summary().unwrap(),
            "Stillwatch: failed checks this session, counted per attempt and not per file: \
             File changed during check = 1.\n\
             Stillwatch: incomplete version checks this session, with their inventory rows \
             printed, counted per attempt and not per file = 2.\n"
        );
        let mut only = Failures::default();
        only.note(Reason::Incomplete, now);
        let summary = only.summary().unwrap();
        assert!(summary.starts_with("Stillwatch: incomplete version checks"));
        assert_eq!(summary.lines().count(), 1);
    }

    #[test]
    fn escapes_untrusted_names_into_printable_ascii() {
        assert_eq!(quoted("it's a\\b"), "'it\\'s a\\\\b'");
        assert_eq!(quoted("a\"b"), "'a\\\"b'");
        assert_eq!(quoted("a\nb\rc\td"), "'a\\nb\\rc\\td'");
        assert_eq!(quoted("\u{1b}[31m\u{7f}"), "'\\u{1b}[31m\\u{7f}'");
        // Bidirectional overrides and other non-ASCII text are escaped.
        assert_eq!(quoted("a\u{202e}exe.txt"), "'a\\u{202e}exe.txt'");
        assert_eq!(quoted("caf\u{e9}\u{1f600}"), "'caf\\u{e9}\\u{1f600}'");
        let line = example(1, "C:\\\u{85}\u{2028}\u{feff}\0.exe", Reason::Unreadable, 1);
        assert!(printable(&line));
    }

    #[test]
    fn long_names_are_capped_without_splitting_escapes() {
        let fitting = "x".repeat(MAX_NAME - 2);
        assert_eq!(quoted(&fitting), format!("'{fitting}'"));
        let long = quoted(&"x".repeat(MAX_NAME - 1));
        assert_eq!(long.len(), MAX_NAME);
        assert!(long.ends_with("...'"));
        for (prefix, c, escape) in [
            ("", '\u{202e}', "\\u{202e}"),
            ("x", '\u{10ffff}', "\\u{10ffff}"),
            ("xy", '\\', "\\\\"),
        ] {
            let escaped = quoted(&format!("{prefix}{}", c.to_string().repeat(100)));
            assert!(escaped.len() <= MAX_NAME, "{escaped}");
            assert!(escaped.len() > MAX_NAME - escape.len(), "{escaped}");
            let body = escaped
                .strip_prefix(&format!("'{prefix}"))
                .and_then(|e| e.strip_suffix("...'"))
                .unwrap();
            // Only whole escapes are kept.
            assert!(body.len().is_multiple_of(escape.len()));
            assert_eq!(body, escape.repeat(body.len() / escape.len()));
            assert!(printable(&format!("{escaped}\n")));
        }
    }
}

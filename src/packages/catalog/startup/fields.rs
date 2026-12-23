//! Which package fields one checked startup row may disclose, and how, as an
//! executable specification.
//!
//! This module is test-only, as its parent is, and only its own tests call it.
//! `row` formats synthetic accepted answers. A `Checked` alone never authorizes
//! publication. Withheld or rejected evidence and live starts get no row and
//! no disclosed reason.
//!
//! # Format
//!
//! A fixture covers a single run. The header, the `swpkg1` tag, the `s` prefix
//! and the framing are provisional examples, not a wire contract, and can
//! change without a new tag before anything uses them. Cells are printable
//! ASCII between literal tabs, and every line ends with LF, including the last.
//! There is no CSV quoting, and readers must not unescape cells automatically.
//! An empty cell was not supplied, as in the list commands. The monitor's `-`
//! placeholder is unrelated.
//!
//! `startup_id` is text and means nothing outside its run. An ID without a row
//! has no answer: package evidence is unavailable, which is never `no-package`.
//!
//! # Evidence
//!
//! A row describes one past check. The target's token user matched the user of
//! Stillwatch's primary token, which may be an alternate administrator and not
//! the desktop user. That implies neither the same session nor the same
//! elevation. The target's token and process identity reads agreed, but may
//! share one source.
//!
//! - `unique`, `not-listed` and `ambiguous`: one complete pass had one, no or
//!   several rows with that name, compared whole and ignoring ASCII case.
//!   `unique` does not prove current registration, ownership, which application
//!   ran or any file version. `not-listed` does not mean uninstalled.
//! - `no-package`: both reads explicitly reported no package.
//!
//! # Package cells
//!
//! Only `unique` fills these, all from the one listed row:
//!
//! - `package_full_name` is opaque: escaped, but never trimmed or parsed.
//! - `framework`, `bundle`, `resource` and `optional` are independent. An
//!   unreadable flag is `unknown` here and leaves `package_type` blank in
//!   `--packages`. Both mean missing evidence. Four `no` cells do not imply an
//!   app that can be launched.
//! - `package_version` is filled only if `version_check` is `agrees`. If it is
//!   blank in a `unique` row, `version_check` explains why, even if the name
//!   seems to hold a version. It never fills in for a file or product version.
//!
//! # Compatibility
//!
//! The monitor's 9, 10 or 11 columns, `--paths-only`, `--packages` and the
//! exporters are unchanged. The examples below are exact bytes, which text tools
//! may not keep. In the tested Windows PowerShell 5.1, `>` wrote UTF-16LE with
//! CRLF and hid a missing final LF, `Import-Csv` lost spaces and
//! `ConvertFrom-Csv` accepted rows of the wrong width, so none of them validates
//! a fixture. Excel was not tested.

use super::Checked;
use crate::{
    cell::escape,
    package_match::{Evidence, VersionCheck},
};
use std::num::NonZeroU64;

const HEADER: &str = "schema\tstartup_id\tresult\tbasis\tpackage_full_name\tframework\tbundle\t\
                      resource\toptional\tversion_check\tpackage_version\n";

/// One synthetic fixture row with its line break.
fn row(startup_id: NonZeroU64, checked: &Checked) -> String {
    let (result, basis, evidence) = match checked {
        Checked::Unique(evidence) => ("unique", "account-name-twice-one-row", Some(evidence)),
        Checked::NotListed => ("not-listed", "account-name-twice-zero-rows", None),
        Checked::Ambiguous => ("ambiguous", "account-name-twice-many-rows", None),
        Checked::NoPackage => ("no-package", "account-no-package-twice", None),
    };
    let package = evidence.map(package).unwrap_or_default().join("\t");
    format!("swpkg1\ts{startup_id}\t{result}\t{basis}\t{package}\n")
}

/// The cells from `package_full_name` on.
fn package(evidence: &Evidence) -> [String; 7] {
    let Evidence {
        full_name,
        flags: [framework, bundle, resource, optional],
        version,
    } = evidence;
    let (version_check, package_version) = match version {
        VersionCheck::Agrees([major, minor, build, revision]) => {
            ("agrees", format!("{major}.{minor}.{build}.{revision}"))
        }
        VersionCheck::Missing => ("missing", String::new()),
        VersionCheck::DecodeFailed => ("decode-failed", String::new()),
        VersionCheck::Conflict => ("conflict", String::new()),
    };
    [
        escape(full_name),
        flag(*framework),
        flag(*bundle),
        flag(*resource),
        flag(*optional),
        version_check.to_owned(),
        package_version,
    ]
}

fn flag(value: Option<bool>) -> String {
    match value {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
    .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package_match::Flags;

    const YES: Option<bool> = Some(true);
    const NO: Option<bool> = Some(false);

    fn unique(full_name: &str, flags: Flags, version: VersionCheck) -> Checked {
        Checked::Unique(Evidence {
            full_name: full_name.to_owned(),
            flags,
            version,
        })
    }

    /// The cells of one line, split as strictly as a reader should.
    fn cells(line: &str) -> Vec<&str> {
        let line = line.strip_suffix('\n').expect("a final LF");
        assert!(line.bytes().all(|byte| matches!(byte, b'\t' | b' '..=b'~')));
        line.split('\t').collect()
    }

    #[test]
    fn names_eleven_columns() {
        assert_eq!(
            cells(HEADER),
            [
                "schema",
                "startup_id",
                "result",
                "basis",
                "package_full_name",
                "framework",
                "bundle",
                "resource",
                "optional",
                "version_check",
                "package_version",
            ]
        );
    }

    #[test]
    fn formats_whole_rows() {
        let examples = [
            (
                1,
                unique(
                    "Contoso.Example_0.65535.7.10_x64__8wekyb3d8bbwe",
                    [YES, NO, None, NO],
                    VersionCheck::Agrees([0, 65535, 7, 10]),
                ),
                "swpkg1\ts1\tunique\taccount-name-twice-one-row\t\
                 Contoso.Example_0.65535.7.10_x64__8wekyb3d8bbwe\t\
                 yes\tno\tunknown\tno\tagrees\t0.65535.7.10\n",
            ),
            (
                2,
                unique(
                    "Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe",
                    [NO, YES, NO, None],
                    VersionCheck::Missing,
                ),
                "swpkg1\ts2\tunique\taccount-name-twice-one-row\t\
                 Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe\t\
                 no\tyes\tno\tunknown\tmissing\t\n",
            ),
            (
                3,
                unique(
                    "Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe",
                    [None, NO, YES, NO],
                    VersionCheck::Conflict,
                ),
                "swpkg1\ts3\tunique\taccount-name-twice-one-row\t\
                 Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe\t\
                 unknown\tno\tyes\tno\tconflict\t\n",
            ),
            // A synthetic hostile name, which no pass would accept.
            (
                4,
                unique(
                    "  =A\tB\r\nC,\"D\" ",
                    [NO, NO, NO, YES],
                    VersionCheck::DecodeFailed,
                ),
                "swpkg1\ts4\tunique\taccount-name-twice-one-row\t  \
                 \\u{3d}A\\tB\\r\\nC,\\\"D\\\" \t\
                 no\tno\tno\tyes\tdecode-failed\t\n",
            ),
            (
                5,
                Checked::NotListed,
                "swpkg1\ts5\tnot-listed\taccount-name-twice-zero-rows\t\t\t\t\t\t\t\n",
            ),
            (
                6,
                Checked::Ambiguous,
                "swpkg1\ts6\tambiguous\taccount-name-twice-many-rows\t\t\t\t\t\t\t\n",
            ),
            (
                u64::MAX,
                Checked::NoPackage,
                "swpkg1\ts18446744073709551615\tno-package\taccount-no-package-twice\
                 \t\t\t\t\t\t\t\n",
            ),
        ];
        for (startup_id, checked, expected) in examples {
            let actual = row(NonZeroU64::new(startup_id).unwrap(), &checked);
            assert_eq!(actual, expected);

            let cells = cells(&actual);
            assert_eq!(cells.len(), 11, "{actual:?}");
            let unfilled = cells[4..].iter().all(|cell| cell.is_empty());
            assert_eq!(unfilled, cells[2] != "unique", "{actual:?}");
            assert_eq!(cells[10].is_empty(), cells[9] != "agrees", "{actual:?}");
        }
    }
}

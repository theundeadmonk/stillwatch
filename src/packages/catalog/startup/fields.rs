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
//! # Embedded versions
//!
//! The paired test sets such rows beside an equally provisional extract of the
//! launches they answer: `swlaunch1`, `startup_id`, `path`, `product_version`
//! and `file_version`, framed as above. Only an equal `startup_id` from the
//! same run relates the two, never position, process ID or path. A launch
//! without an answer stands as it is, and nothing waits for one.
//!
//! - `path` is where the launched file was seen, not proof that the package
//!   owns it.
//! - `product_version` and `file_version` are each what a row displays, not raw
//!   resource text: the cleaned and perhaps shortened text of that version or,
//!   without any, the fixed numeric product or file version respectively. An
//!   empty cell means that the file had neither or that its inspection was
//!   incomplete. A version that is a lone hyphen is `\u{2d}`.
//! - Product, file and package versions can differ or be missing separately.
//!   None fills in for another.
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
    use crate::{
        delivery::{self, Limits, Owner, Reads, Refusal},
        inspect::{Change, Launch, Metadata, Mode},
        package_match::Flags,
        pe::FixedVersions,
    };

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

    /// Every start in the paired run has this process ID, native image and
    /// path, so none of them can tell two apart. The repeated ID is artificial.
    const PID: u32 = 4244;
    const IMAGE: &str = r"\Device\HarddiskVolume3\Contoso\example.exe";
    const PATH: &str = r"C:\Contoso\example.exe";

    /// Reads under which every answer from tick 1 and generation 1 holds.
    struct Steady;

    impl Reads for Steady {
        fn tick(&self) -> Option<u64> {
            Some(1)
        }
        fn generation(&self) -> u64 {
            1
        }
        fn cancelled(&self) -> bool {
            false
        }
    }

    /// A synthetic process object, which alone decides what its check finds.
    struct Object {
        full_name: &'static str,
        version: VersionCheck,
    }

    impl Object {
        fn check(&self) -> Result<delivery::Evidence<Checked>, Refusal> {
            Ok(delivery::Evidence {
                marker: unique(self.full_name, [NO; 4], self.version),
                pass_start: 1,
                generation: 1,
            })
        }
    }

    fn launch(product_version: Option<&str>, file_version: Option<&str>) -> Launch {
        Launch {
            path: PATH.to_owned(),
            metadata: Metadata {
                product_version: product_version.map(str::to_owned),
                file_version: file_version.map(str::to_owned),
                ..Metadata::default()
            },
            change: Change::Uncached,
            incomplete: false,
            permissions: None,
            replacement: None,
        }
    }

    /// The five cells of one launch with their line break.
    fn launch_row(startup_id: NonZeroU64, launch: &Launch) -> String {
        let path = escape(&launch.path);
        let [product_version, file_version] = [
            launch.metadata.display_product_version(),
            launch.metadata.display_file_version(),
        ]
        .map(|version| version.as_deref().map(escape).unwrap_or_default());
        format!("swlaunch1\ts{startup_id}\t{path}\t{product_version}\t{file_version}\n")
    }

    #[test]
    fn launch_versions_without_texts_are_the_fixed_ones() {
        let mut launch = launch(None, None);
        launch.metadata.fixed = Some(FixedVersions {
            file: [1, 2, 3, 4],
            product: [5, 6, 7, 8],
        });
        assert_eq!(
            launch_row(NonZeroU64::MIN, &launch),
            "swlaunch1\ts1\tC:\\\\Contoso\\\\example.exe\t5.6.7.8\t1.2.3.4\n"
        );
    }

    #[test]
    fn pairs_versions_only_by_the_accepted_id() {
        let limits = Limits {
            tickets: 2,
            observation_age: 10,
            pass_age: 10,
        };
        let owner = Owner::new(Mode::Full, limits, &Steady).unwrap();
        let starts = [
            (
                launch(Some("=7.1"), None),
                "Contoso.Agrees_2.5.0.3_x64__8wekyb3d8bbwe",
                VersionCheck::Agrees([2, 5, 0, 3]),
                true,
            ),
            // Numbered, but never checked.
            (
                launch(None, Some("-")),
                "Contoso.Unchecked_6.6.6.6_x64__8wekyb3d8bbwe",
                VersionCheck::Agrees([6, 6, 6, 6]),
                false,
            ),
            (
                launch(Some("9\u{202e}β"), Some("4.3.2.1")),
                "Contoso.Conflict_1.2.3.4_x64__8wekyb3d8bbwe",
                VersionCheck::Conflict,
                true,
            ),
        ];
        let [(first, first_job), (second, second_job), (third, third_job)] =
            starts.map(|(launch, full_name, version, eligible)| {
                let visit = owner.startup(
                    PID,
                    |_| Some(Object { full_name, version }),
                    |_| Some(IMAGE.to_owned()),
                    // Stands for an ordinary row that was written.
                    |_, _| true,
                    |_| eligible,
                );
                assert!(visit.written);
                (launch_row(visit.id.unwrap(), &launch), visit.job)
            });
        assert!(second_job.is_none());

        // The last start is answered first.
        let answers = [third_job, first_job].map(|job| {
            let completion = job.unwrap().evaluate(Object::check).unwrap();
            let (startup_id, checked) = completion.accept(|_| Ok(())).unwrap();
            row(startup_id, &checked)
        });
        let answers = answers.each_ref().map(|answer| cells(answer));
        assert_eq!(answers.each_ref().map(|answer| answer[1]), ["s3", "s1"]);

        // Each launch, then the full name, version check and package version
        // of the answer with its ID, if there is one.
        let expected = [
            (
                "swlaunch1\ts1\tC:\\\\Contoso\\\\example.exe\t\\u{3d}7.1\t\n",
                Some([
                    "Contoso.Agrees_2.5.0.3_x64__8wekyb3d8bbwe",
                    "agrees",
                    "2.5.0.3",
                ]),
            ),
            (
                "swlaunch1\ts2\tC:\\\\Contoso\\\\example.exe\t\t\\u{2d}\n",
                None,
            ),
            (
                "swlaunch1\ts3\tC:\\\\Contoso\\\\example.exe\t9\\u{202e}\\u{3b2}\t4.3.2.1\n",
                Some([
                    "Contoso.Conflict_1.2.3.4_x64__8wekyb3d8bbwe",
                    "conflict",
                    "",
                ]),
            ),
        ];
        for (actual, (line, package)) in [first, second, third].iter().zip(expected) {
            assert_eq!(actual, line);
            let launch = cells(actual);
            let answer = answers.iter().find(|answer| answer[1] == launch[1]);
            assert_eq!(
                answer.map(|answer| [answer[4], answer[9], answer[10]]),
                package
            );
        }
    }
}

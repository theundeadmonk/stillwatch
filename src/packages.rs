//! The standalone `--packages` command: one read-only pass over the app
//! packages Windows reports for the calling user, through the WinRT
//! `PackageManager`. Only package identity and type flags are read: no
//! package folder, manifest, file or app list is opened, and package text
//! is untrusted. Software monitoring reads the same listing through `visit`.

/// Indexes the same listing for `package_match`, also test-only.
#[cfg(test)]
mod reader;

/// Discards such an index when Windows reports a package change, also
/// test-only.
#[cfg(test)]
mod catalog;

use crate::cell::escape;
use std::{
    io::{self, Write},
    marker::PhantomData,
};
use windows::{
    ApplicationModel::{Package, PackageVersion},
    Management::Deployment::{PackageManager, PackageTypes},
    System::ProcessorArchitecture,
    Win32::{
        Foundation::E_ACCESSDENIED,
        System::WinRT::{RO_INIT_MULTITHREADED, RoActivateInstance, RoInitialize, RoUninitialize},
    },
    core::{HRESULT, HSTRING, Interface, Result, RuntimeName},
};

const HEADER: &str = "package_type\tfull_name\tfamily_name\tname\tpublisher\tpublisher_id\t\
                      architecture\tresource_id\tpackage_version\n";

const WRITE_FAILED: &str = "Stillwatch: could not write the package list.\n";

/// Every package type this command lists, named one by one: the default
/// query omits some, and `PackageTypes::All` is newer than the proposed
/// minimum Windows version.
const TYPES: PackageTypes = PackageTypes(
    PackageTypes::Main.0
        | PackageTypes::Framework.0
        | PackageTypes::Bundle.0
        | PackageTypes::Resource.0
        | PackageTypes::Optional.0,
);

/// UTF-16 unit limits of the identity strings, from the Windows SDK.
const FULL_NAME: usize = 127;
const FAMILY_NAME: usize = 64;
const NAME: usize = 50;
const PUBLISHER: usize = 8192;
const PUBLISHER_ID: usize = 13;
const RESOURCE_ID: usize = 30;

/// The most bytes of text in one `Listed`: at most three per UTF-16 unit, and a
/// version of four numbers up to 65535.
pub const LISTED_BYTES: usize =
    (FULL_NAME + FAMILY_NAME + NAME + PUBLISHER_ID + RESOURCE_ID) * 3 + 23;

/// Bounds on one pass.
struct Limits {
    /// Packages returned, including skipped ones, before one more call
    /// checks for the end.
    items: usize,
    /// Bytes of complete data rows written.
    bytes: usize,
}

const LIMITS: Limits = Limits {
    items: 8192,
    bytes: 8 << 20,
};

/// The values read from one package, each as Windows returned it.
struct Item {
    /// FullName, FamilyName, Name, Publisher, PublisherId and ResourceId.
    names: [Result<HSTRING>; 6],
    architecture: Result<ProcessorArchitecture>,
    version: Result<PackageVersion>,
    /// IsFramework, IsBundle, IsResourcePackage and IsOptional.
    flags: [Result<bool>; 4],
}

/// What one pass listed, and any gaps in it. Holds only codes, never
/// Windows error objects or package text.
#[derive(Debug, Default, PartialEq, Eq)]
struct Report {
    /// Packages without a usable identity or full name.
    skipped: u32,
    /// Cells left blank because their value was unusable, in listed rows.
    omitted: u32,
    /// The first Windows error, in the order the values are read, behind a
    /// skipped package or an omitted cell of a listed row.
    first_error: Option<HRESULT>,
    item_limit: bool,
    output_limit: bool,
    /// The step and error that ended the pass early.
    stopped: Option<(&'static str, HRESULT)>,
}

impl Report {
    fn stopped(step: &'static str, code: HRESULT) -> Self {
        Self {
            stopped: Some((step, code)),
            ..Self::default()
        }
    }

    fn failed(&mut self, error: Option<HRESULT>) {
        if self.first_error.is_none() {
            self.first_error = error;
        }
    }

    /// The cell, or a blank one counted as omitted.
    fn cell(&mut self, value: std::result::Result<String, Option<HRESULT>>) -> String {
        value.unwrap_or_else(|error| {
            self.omitted += 1;
            self.failed(error);
            String::new()
        })
    }

    /// One output row with its line break. `None`, with the failure noted,
    /// if the package has no usable identity or full name.
    fn row(&mut self, item: Result<Item>) -> Option<String> {
        let item = item.map_err(|error| self.failed(Some(error.code()))).ok()?;
        let [
            full_name,
            family_name,
            name,
            publisher,
            publisher_id,
            resource_id,
        ] = item.names;
        let full_name = text(full_name, FULL_NAME, false)
            .map_err(|error| self.failed(error))
            .ok()?;
        // Checked in the order `item` reads the values, so the first error
        // noted is the first Windows returned.
        let family_name = self.cell(text(family_name, FAMILY_NAME, false));
        let name = self.cell(text(name, NAME, false));
        let publisher = self.cell(text(publisher, PUBLISHER, false));
        let publisher_id = self.cell(text(publisher_id, PUBLISHER_ID, false));
        let resource_id = self.cell(text(resource_id, RESOURCE_ID, true));
        let architecture = self.cell(item.architecture.map(architecture).map_err(code));
        let version = self.cell(item.version.map(version).map_err(code));
        let package_type = self.cell(package_type(item.flags));
        let cells = [
            package_type,
            full_name,
            family_name,
            name,
            publisher,
            publisher_id,
            architecture,
            resource_id,
            version,
        ];
        Some(cells.join("\t") + "\n")
    }
}

fn code(error: windows::core::Error) -> Option<HRESULT> {
    Some(error.code())
}

/// An identity string, escaped.
fn text(
    value: Result<HSTRING>,
    limit: usize,
    empty: bool,
) -> std::result::Result<String, Option<HRESULT>> {
    plain(value, limit, empty).map(|text| escape(&text))
}

/// An identity string as it is. `Err` for a failed read, an empty value
/// unless `empty` allows it, more than `limit` units, a NUL or invalid
/// UTF-16; nothing is repaired.
fn plain(
    value: Result<HSTRING>,
    limit: usize,
    empty: bool,
) -> std::result::Result<String, Option<HRESULT>> {
    let value = value.map_err(code)?;
    // The length is checked before the text is copied.
    if value.len() > limit || (value.is_empty() && !empty) || value.contains(&0) {
        return Err(None);
    }
    String::from_utf16(&value).map_err(|_| None)
}

/// The true type flags joined in a fixed order, or `main` if none is set.
/// `Err` if any flag could not be read, so main is never assumed.
fn package_type(flags: [Result<bool>; 4]) -> std::result::Result<String, Option<HRESULT>> {
    let mut labels = Vec::new();
    for (flag, label) in flags
        .into_iter()
        .zip(["framework", "bundle", "resource", "optional"])
    {
        if flag.map_err(code)? {
            labels.push(label);
        }
    }
    Ok(if labels.is_empty() {
        "main".to_owned()
    } else {
        labels.join("+")
    })
}

/// A fixed label, or the value in decimal for an architecture added later.
fn architecture(value: ProcessorArchitecture) -> String {
    let label = match value {
        ProcessorArchitecture::X86 => "x86",
        ProcessorArchitecture::X64 => "x64",
        ProcessorArchitecture::Arm => "arm",
        ProcessorArchitecture::Arm64 => "arm64",
        ProcessorArchitecture::Neutral => "neutral",
        ProcessorArchitecture::X86OnArm64 => "x86a64",
        ProcessorArchitecture::Unknown => "unknown",
        other => return other.0.to_string(),
    };
    label.to_owned()
}

fn version(value: PackageVersion) -> String {
    format!(
        "{}.{}.{}.{}",
        value.Major, value.Minor, value.Build, value.Revision
    )
}

/// The calling thread's membership of the multithreaded apartment, left on
/// drop. Not `Send`, so it is left on the thread that joined.
pub struct Apartment(PhantomData<*const ()>);

impl Apartment {
    pub fn enter() -> Result<Self> {
        // Joins the multithreaded apartment for this thread only. Any success,
        // including S_FALSE, is balanced by exactly one RoUninitialize.
        unsafe { RoInitialize(RO_INIT_MULTITHREADED) }?;
        Ok(Self(PhantomData))
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        // This thread joined successfully, and every WinRT object of the
        // pass was released before this guard.
        unsafe { RoUninitialize() };
    }
}

/// Lists the calling user's packages to `out` and summarizes gaps on `err`.
/// Returns the exit code: 0 complete, 2 incomplete, 1 output failure.
pub fn run(out: &mut impl Write, err: &mut impl Write) -> u8 {
    finish(pass(out, query), err)
}

/// Writes the header, then the rows `list` produces, then flushes.
fn pass<W: Write>(
    out: &mut W,
    list: impl FnOnce(&mut W) -> io::Result<Report>,
) -> io::Result<Report> {
    out.write_all(HEADER.as_bytes())?;
    let report = list(out)?;
    out.flush()?;
    Ok(report)
}

fn finish(result: io::Result<Report>, err: &mut impl Write) -> u8 {
    match result {
        Ok(report) => match diagnostic(&report) {
            Some(line) => {
                let _ = err.write_all(line.as_bytes());
                2
            }
            None => 0,
        },
        Err(_) => {
            let _ = err.write_all(WRITE_FAILED.as_bytes());
            1
        }
    }
}

/// Queries Windows once, with the caller's own rights.
fn query(out: &mut impl Write) -> io::Result<Report> {
    walk(|advance, current| list(out, &LIMITS, advance, current))
        .unwrap_or_else(|(step, code)| Ok(Report::stopped(step, code)))
}

/// Has Windows list the calling user's packages once and gives `read` the two
/// calls that `list` needs. `Err` holds the step that failed before that.
fn walk<T>(
    read: impl FnOnce(&mut dyn FnMut() -> Result<bool>, &mut dyn FnMut() -> Result<Result<Item>>) -> T,
) -> std::result::Result<T, (&'static str, HRESULT)> {
    // Declared before every WinRT object, so it is dropped after all of them.
    let _apartment = Apartment::enter().map_err(|error| ("setup", error.code()))?;
    // The class name is a valid string and this thread is in the
    // multithreaded apartment. Direct activation avoids the generated
    // constructor's fallback to loading a DLL itself.
    let manager = unsafe { RoActivateInstance(&HSTRING::from(PackageManager::NAME)) }
        .and_then(|instance| instance.cast::<PackageManager>())
        .map_err(|error| ("activation", error.code()))?;
    // A null user SID means the calling user.
    let packages = manager
        .FindPackagesByUserSecurityIdWithPackageTypes(&HSTRING::new(), TYPES)
        .map_err(|error| ("query", error.code()))?;
    let cursor = packages
        .First()
        .map_err(|error| ("iteration", error.code()))?;
    let mut first = true;
    Ok(read(
        &mut || {
            if std::mem::take(&mut first) {
                cursor.HasCurrent()
            } else {
                cursor.MoveNext()
            }
        },
        &mut || cursor.Current().map(|package| item(&package)),
    ))
}

/// Why a package, or its name, is of no use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unusable {
    /// Windows returned an error, which may pass.
    Failed,
    /// Windows returned something that is not valid.
    Malformed,
}

impl From<Option<HRESULT>> for Unusable {
    fn from(error: Option<HRESULT>) -> Self {
        error.map_or(Self::Malformed, |_| Self::Failed)
    }
}

/// What the versions of one package have in common, as long as they can replace
/// each other.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Group {
    pub family_name: Box<str>,
    /// IsFramework, IsBundle, IsResourcePackage and IsOptional.
    pub flags: [bool; 4],
    pub architecture: i32,
    pub resource_id: Box<str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Details {
    pub group: Group,
    pub name: Box<str>,
    pub publisher_id: Box<str>,
    pub version: Box<str>,
}

/// One package for software monitoring, not escaped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub full_name: std::result::Result<String, Unusable>,
    /// All of them or none.
    pub details: std::result::Result<Details, Unusable>,
}

impl From<Result<Item>> for Listed {
    fn from(item: Result<Item>) -> Self {
        let Ok(item) = item else {
            return Self {
                full_name: Err(Unusable::Failed),
                details: Err(Unusable::Failed),
            };
        };
        let [full_name, family_name, name, _, publisher_id, resource_id] = item.names;
        let details = || {
            let [framework, bundle, resource, optional] = item.flags;
            Ok(Details {
                group: Group {
                    family_name: plain(family_name, FAMILY_NAME, false)?.into(),
                    flags: [
                        framework.map_err(code)?,
                        bundle.map_err(code)?,
                        resource.map_err(code)?,
                        optional.map_err(code)?,
                    ],
                    architecture: item.architecture.map_err(code)?.0,
                    resource_id: plain(resource_id, RESOURCE_ID, true)?.into(),
                },
                name: plain(name, NAME, false)?.into(),
                publisher_id: plain(publisher_id, PUBLISHER_ID, false)?.into(),
                version: item.version.map(version).map_err(code)?.into(),
            })
        };
        Self {
            full_name: plain(full_name, FULL_NAME, false).map_err(Unusable::from),
            details: details().map_err(|error: Option<HRESULT>| error.into()),
        }
    }
}

/// Gives each of the calling user's packages to `each` until it returns false.
/// Returns whether the end of the list was reached without an error.
pub fn visit(mut each: impl FnMut(Listed) -> bool) -> bool {
    walk(|advance, current| {
        loop {
            match advance() {
                Ok(true) => {}
                Ok(false) => return true,
                Err(_) => return false,
            }
            if !current().is_ok_and(|item| each(item.into())) {
                return false;
            }
        }
    })
    .unwrap_or(false)
}

/// Reads only the identity and type flags of `package`. `Err` if it has no
/// identity.
fn item(package: &Package) -> Result<Item> {
    let id = package.Id()?;
    Ok(Item {
        names: [
            id.FullName(),
            id.FamilyName(),
            id.Name(),
            id.Publisher(),
            id.PublisherId(),
            id.ResourceId(),
        ],
        architecture: id.Architecture(),
        version: id.Version(),
        flags: [
            package.IsFramework(),
            package.IsBundle(),
            package.IsResourcePackage(),
            package.IsOptional(),
        ],
    })
}

/// Streams one row per package to `out`, in the order returned. `advance`
/// reports whether there is a current package, first by `HasCurrent`, then
/// by `MoveNext`, and `current` reads it. Any error from either ends the
/// pass without retry.
fn list(
    out: &mut impl Write,
    limits: &Limits,
    mut advance: impl FnMut() -> Result<bool>,
    mut current: impl FnMut() -> Result<Result<Item>>,
) -> io::Result<Report> {
    let mut report = Report::default();
    let mut items = 0;
    let mut written = 0;
    loop {
        match advance() {
            Ok(true) => {}
            Ok(false) => break,
            Err(error) => {
                report.stopped = Some(("iteration", error.code()));
                break;
            }
        }
        // Past the item limit the package is never read.
        if items == limits.items {
            report.item_limit = true;
            break;
        }
        items += 1;
        let item = match current() {
            Ok(item) => item,
            Err(error) => {
                report.stopped = Some(("iteration", error.code()));
                break;
            }
        };
        let listed = (report.omitted, report.first_error);
        let Some(row) = report.row(item) else {
            report.skipped += 1;
            continue;
        };
        if written + row.len() > limits.bytes {
            // The row is not listed, so neither are its gaps.
            (report.omitted, report.first_error) = listed;
            report.output_limit = true;
            break;
        }
        out.write_all(row.as_bytes())?;
        written += row.len();
    }
    Ok(report)
}

/// A line of fixed labels, counts and error codes for an incomplete pass.
/// Never includes package text or Windows error messages.
fn diagnostic(report: &Report) -> Option<String> {
    let mut gaps = Vec::new();
    if report.skipped > 0 {
        gaps.push(format!("packages skipped = {}", report.skipped));
    }
    if report.omitted > 0 {
        gaps.push(format!("values omitted = {}", report.omitted));
    }
    if let Some(code) = report.first_error {
        gaps.push(format!("first package {}", error(code)));
    }
    if report.item_limit {
        gaps.push("package limit reached".to_owned());
    }
    if report.output_limit {
        gaps.push("output limit reached".to_owned());
    }
    if let Some((step, code)) = report.stopped {
        gaps.push(format!("listing stopped at {step} ({})", error(code)));
    }
    (!gaps.is_empty()).then(|| {
        format!(
            "Stillwatch: incomplete package list: {}.\n",
            gaps.join(", ")
        )
    })
}

fn error(code: HRESULT) -> String {
    let text = format!("error 0x{:08X}", code.0 as u32);
    if code == E_ACCESSDENIED {
        text + ", access denied"
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use windows::{
        Win32::Foundation::{E_FAIL, E_NOINTERFACE, E_UNEXPECTED},
        core::Error,
    };

    fn fail(code: HRESULT) -> Error {
        Error::from_hresult(code)
    }

    /// A main x64 package of the given identity.
    fn package(name: &str, publisher_id: &str, version: [u16; 4]) -> Item {
        let full = format!(
            "{name}_{}.{}.{}.{}_x64__{publisher_id}",
            version[0], version[1], version[2], version[3]
        );
        let family = format!("{name}_{publisher_id}");
        Item {
            names: [
                Ok(HSTRING::from(full)),
                Ok(HSTRING::from(family)),
                Ok(HSTRING::from(name)),
                Ok(HSTRING::from("CN=Example")),
                Ok(HSTRING::from(publisher_id)),
                Ok(HSTRING::new()),
            ],
            architecture: Ok(ProcessorArchitecture::X64),
            version: Ok(PackageVersion {
                Major: version[0],
                Minor: version[1],
                Build: version[2],
                Revision: version[3],
            }),
            flags: [Ok(false), Ok(false), Ok(false), Ok(false)],
        }
    }

    fn flags(set: [bool; 4]) -> [Result<bool>; 4] {
        set.map(Ok)
    }

    #[test]
    fn monitoring_reads_the_same_values_without_escapes() {
        let mut item = package("=Odd", "8wekyb3d8bbwe", [1, 10, 0, 65535]);
        item.names[5] = Ok("split.scale-200".into());
        item.flags = flags([false, false, true, false]);
        // Not used, so it does not matter.
        item.names[3] = Err(fail(E_FAIL));
        let listed = Listed::from(Ok(item));
        assert_eq!(
            listed,
            Listed {
                full_name: Ok("=Odd_1.10.0.65535_x64__8wekyb3d8bbwe".into()),
                details: Ok(Details {
                    group: Group {
                        family_name: "=Odd_8wekyb3d8bbwe".into(),
                        flags: [false, false, true, false],
                        architecture: ProcessorArchitecture::X64.0,
                        resource_id: "split.scale-200".into(),
                    },
                    name: "=Odd".into(),
                    publisher_id: "8wekyb3d8bbwe".into(),
                    version: "1.10.0.65535".into(),
                }),
            }
        );
    }

    #[test]
    fn monitoring_tells_a_failed_read_from_malformed_data() {
        use Unusable::{Failed, Malformed};
        let read = |change: fn(&mut Item)| {
            let mut item = package("A", "1", [1, 0, 0, 0]);
            change(&mut item);
            let listed = Listed::from(Ok(item));
            (listed.full_name.err(), listed.details.err())
        };
        assert_eq!(read(|_| {}), (None, None));
        let failures: [fn(&mut Item); 7] = [
            |item| item.names[1] = Err(fail(E_FAIL)),
            |item| item.names[2] = Err(fail(E_FAIL)),
            |item| item.names[4] = Err(fail(E_ACCESSDENIED)),
            |item| item.names[5] = Err(fail(E_FAIL)),
            |item| item.architecture = Err(fail(E_FAIL)),
            |item| item.version = Err(fail(E_FAIL)),
            |item| item.flags[3] = Err(fail(E_FAIL)),
        ];
        for failure in failures {
            assert_eq!(read(failure), (None, Some(Failed)));
        }
        assert_eq!(
            read(|item| item.names[2] = Ok(HSTRING::from_wide(&[0xd800]))),
            (None, Some(Malformed))
        );
        assert_eq!(
            read(|item| item.names[0] = Ok(HSTRING::new())),
            (Some(Malformed), None)
        );
        assert_eq!(
            read(|item| item.names[0] = Err(fail(E_FAIL))),
            (Some(Failed), None)
        );
        let none = Listed::from(Err(fail(E_FAIL)));
        assert_eq!((none.full_name, none.details), (Err(Failed), Err(Failed)));
    }

    /// One step of a scripted listing.
    enum Step {
        Package(Result<Item>),
        /// `Current` fails for this position.
        Current(HRESULT),
        /// `HasCurrent` or `MoveNext` fails.
        Advance(HRESULT),
    }

    #[derive(Debug, Default, PartialEq, Eq)]
    struct Calls {
        advance: usize,
        current: usize,
    }

    /// Runs one pass over `steps` and returns the exit code, stdout, stderr
    /// and how often each iterator call was made.
    fn run_steps(steps: Vec<Step>, limits: Limits) -> (u8, String, String, Calls) {
        let mut out = Vec::new();
        let (code, err, calls) = run_into(&mut out, steps, limits);
        (code, String::from_utf8(out).unwrap(), err, calls)
    }

    fn run_into(out: &mut impl Write, steps: Vec<Step>, limits: Limits) -> (u8, String, Calls) {
        let steps = RefCell::new(steps.into_iter());
        let pending = RefCell::new(None);
        let calls = RefCell::new(Calls::default());
        let mut err = Vec::new();
        let code = finish(
            pass(out, |out| {
                list(
                    out,
                    &limits,
                    || {
                        calls.borrow_mut().advance += 1;
                        match steps.borrow_mut().next() {
                            None => Ok(false),
                            Some(Step::Advance(code)) => Err(fail(code)),
                            Some(step) => {
                                *pending.borrow_mut() = Some(step);
                                Ok(true)
                            }
                        }
                    },
                    || {
                        calls.borrow_mut().current += 1;
                        match pending.borrow_mut().take() {
                            Some(Step::Package(item)) => Ok(item),
                            Some(Step::Current(code)) => Err(fail(code)),
                            _ => panic!("Current without a current package"),
                        }
                    },
                )
            }),
            &mut err,
        );
        (code, String::from_utf8(err).unwrap(), calls.into_inner())
    }

    fn unlimited() -> Limits {
        Limits {
            items: 100,
            bytes: 1 << 20,
        }
    }

    fn rows(out: &str) -> Vec<&str> {
        let mut lines = out.split_terminator('\n');
        assert_eq!(lines.next(), Some(HEADER.trim_end()));
        lines.collect()
    }

    #[test]
    fn rows_follow_the_nine_column_contract() {
        assert_eq!(HEADER.split('\t').count(), 9);
        assert!(HEADER.is_ascii() && HEADER.ends_with('\n'));
        let older = package("Contoso.App", "8wekyb3d8bbwe", [1, 2, 3, 4]);
        let newer = package("Contoso.App", "8wekyb3d8bbwe", [1, 10, 0, 0]);
        let mut arm = package("Contoso.Runtime", "8wekyb3d8bbwe", [2, 0, 0, 0]);
        arm.architecture = Ok(ProcessorArchitecture::Arm64);
        arm.flags = flags([true, false, false, false]);
        let mut x86 = package("Contoso.Runtime", "8wekyb3d8bbwe", [2, 0, 0, 0]);
        x86.names[0] = Ok("Contoso.Runtime_2.0.0.0_x86__8wekyb3d8bbwe".into());
        x86.architecture = Ok(ProcessorArchitecture::X86);
        x86.flags = flags([true, false, false, false]);
        let mut resource = package("Contoso.App", "8wekyb3d8bbwe", [1, 2, 3, 4]);
        resource.names[0] = Ok("Contoso.App_1.2.3.4_neutral_split.scale-200_8wekyb3d8bbwe".into());
        resource.names[5] = Ok("split.scale-200".into());
        resource.architecture = Ok(ProcessorArchitecture::Neutral);
        resource.flags = flags([false, false, true, false]);
        let mut bundle = package("Contoso.App", "8wekyb3d8bbwe", [1, 2, 3, 4]);
        bundle.names[5] = Ok("~".into());
        bundle.flags = flags([false, true, false, false]);
        let mut optional = package("Contoso.Extra", "8wekyb3d8bbwe", [65535; 4]);
        optional.architecture = Ok(ProcessorArchitecture::X86OnArm64);
        optional.flags = flags([false, false, true, true]);
        let mut odd = package("=Odd\tName", "-1", [0; 4]);
        odd.names[3] = Ok("@CN=\u{e9}\u{202e}\n".into());
        odd.architecture = Ok(ProcessorArchitecture::Unknown);
        let mut future = package("Future", "1", [0; 4]);
        future.architecture = Ok(ProcessorArchitecture(99));
        future.flags = flags([true; 4]);
        let steps = [
            older, newer, arm, x86, resource, bundle, optional, odd, future,
        ]
        .into_iter()
        .map(|item| Step::Package(Ok(item)))
        .collect();
        let (code, out, err, calls) = run_steps(steps, unlimited());
        assert_eq!((code, err.as_str()), (0, ""));
        assert_eq!(
            rows(&out),
            [
                "main\tContoso.App_1.2.3.4_x64__8wekyb3d8bbwe\tContoso.App_8wekyb3d8bbwe\t\
                 Contoso.App\tCN=Example\t8wekyb3d8bbwe\tx64\t\t1.2.3.4",
                "main\tContoso.App_1.10.0.0_x64__8wekyb3d8bbwe\tContoso.App_8wekyb3d8bbwe\t\
                 Contoso.App\tCN=Example\t8wekyb3d8bbwe\tx64\t\t1.10.0.0",
                "framework\tContoso.Runtime_2.0.0.0_x64__8wekyb3d8bbwe\t\
                 Contoso.Runtime_8wekyb3d8bbwe\tContoso.Runtime\tCN=Example\t8wekyb3d8bbwe\t\
                 arm64\t\t2.0.0.0",
                "framework\tContoso.Runtime_2.0.0.0_x86__8wekyb3d8bbwe\t\
                 Contoso.Runtime_8wekyb3d8bbwe\tContoso.Runtime\tCN=Example\t8wekyb3d8bbwe\t\
                 x86\t\t2.0.0.0",
                "resource\tContoso.App_1.2.3.4_neutral_split.scale-200_8wekyb3d8bbwe\t\
                 Contoso.App_8wekyb3d8bbwe\tContoso.App\tCN=Example\t8wekyb3d8bbwe\tneutral\t\
                 split.scale-200\t1.2.3.4",
                "bundle\tContoso.App_1.2.3.4_x64__8wekyb3d8bbwe\tContoso.App_8wekyb3d8bbwe\t\
                 Contoso.App\tCN=Example\t8wekyb3d8bbwe\tx64\t~\t1.2.3.4",
                "resource+optional\tContoso.Extra_65535.65535.65535.65535_x64__8wekyb3d8bbwe\t\
                 Contoso.Extra_8wekyb3d8bbwe\tContoso.Extra\tCN=Example\t8wekyb3d8bbwe\t\
                 x86a64\t\t65535.65535.65535.65535",
                "main\t\\u{3d}Odd\\tName_0.0.0.0_x64__-1\t\\u{3d}Odd\\tName_-1\t\
                 \\u{3d}Odd\\tName\t\\u{40}CN=\\u{e9}\\u{202e}\\n\t\\u{2d}1\tunknown\t\t0.0.0.0",
                "framework+bundle+resource+optional\tFuture_0.0.0.0_x64__1\tFuture_1\tFuture\t\
                 CN=Example\t1\t99\t\t0.0.0.0",
            ]
        );
        assert!(
            out.bytes()
                .all(|b| b == b'\t' || b == b'\n' || (0x20..0x7f).contains(&b))
        );
        // One HasCurrent, then a MoveNext after each package.
        assert_eq!(
            calls,
            Calls {
                advance: 10,
                current: 9
            }
        );
    }

    #[test]
    fn unusable_identities_are_skipped_and_other_cells_blanked() {
        let mut no_full_name = package("A", "1", [1, 0, 0, 0]);
        no_full_name.names[0] = Err(fail(E_UNEXPECTED));
        let mut empty_full_name = package("B", "1", [1, 0, 0, 0]);
        empty_full_name.names[0] = Ok(HSTRING::new());
        let mut gaps = package("C", "1", [1, 0, 0, 0]);
        gaps.names[1] = Ok(HSTRING::new());
        gaps.names[2] = Ok(HSTRING::from_wide(&[0x43, 0xd800]));
        gaps.names[3] = Ok(HSTRING::from_wide(&[0x43, 0, 0x44]));
        gaps.names[4] = Err(fail(E_FAIL));
        gaps.names[5] = Err(fail(E_FAIL));
        gaps.architecture = Err(fail(E_FAIL));
        gaps.version = Err(fail(E_FAIL));
        // An unreadable flag blanks the type instead of implying main.
        let mut no_flag = package("D", "1", [1, 0, 0, 0]);
        no_flag.flags = [Ok(true), Ok(false), Ok(false), Err(fail(E_NOINTERFACE))];
        let steps = vec![
            Step::Package(Err(fail(E_ACCESSDENIED))),
            Step::Package(Ok(no_full_name)),
            Step::Package(Ok(empty_full_name)),
            Step::Package(Ok(gaps)),
            Step::Package(Ok(no_flag)),
            Step::Package(Ok(package("E", "1", [1, 0, 0, 0]))),
        ];
        let (code, out, err, _) = run_steps(steps, unlimited());
        assert_eq!(code, 2);
        assert_eq!(
            rows(&out),
            [
                "main\tC_1.0.0.0_x64__1\t\t\t\t\t\t\t",
                "\tD_1.0.0.0_x64__1\tD_1\tD\tCN=Example\t1\tx64\t\t1.0.0.0",
                "main\tE_1.0.0.0_x64__1\tE_1\tE\tCN=Example\t1\tx64\t\t1.0.0.0",
            ]
        );
        assert_eq!(
            err,
            "Stillwatch: incomplete package list: packages skipped = 3, values omitted = 8, \
             first package error 0x80070005, access denied.\n"
        );
    }

    #[test]
    fn the_first_error_follows_the_order_values_are_read() {
        // The type column comes first, but the flags are read after the
        // family name.
        let mut item = package("A", "1", [1, 0, 0, 0]);
        item.names[1] = Err(fail(E_ACCESSDENIED));
        item.flags[0] = Err(fail(E_NOINTERFACE));
        // The architecture column comes before resource_id, but is read after.
        let mut later = package("B", "1", [1, 0, 0, 0]);
        later.names[5] = Err(fail(E_UNEXPECTED));
        later.architecture = Err(fail(E_FAIL));
        for (item, first) in [(item, "0x80070005, access denied"), (later, "0x8000FFFF")] {
            let (code, _, err, _) = run_steps(vec![Step::Package(Ok(item))], unlimited());
            assert_eq!(code, 2);
            assert_eq!(
                err,
                format!(
                    "Stillwatch: incomplete package list: values omitted = 2, \
                     first package error {first}.\n"
                )
            );
        }
    }

    #[test]
    fn identity_strings_are_bounded_and_never_repaired() {
        let limits = [
            FULL_NAME,
            FAMILY_NAME,
            NAME,
            PUBLISHER,
            PUBLISHER_ID,
            RESOURCE_ID,
        ];
        assert_eq!(limits, [127, 64, 50, 8192, 13, 30]);
        for limit in limits {
            let at = HSTRING::from("a".repeat(limit));
            assert_eq!(text(Ok(at), limit, false), Ok("a".repeat(limit)));
            let over = HSTRING::from("a".repeat(limit + 1));
            assert_eq!(text(Ok(over), limit, false), Err(None));
        }
        assert_eq!(
            text(Ok(HSTRING::new()), RESOURCE_ID, true),
            Ok(String::new())
        );
        assert_eq!(text(Ok(HSTRING::new()), NAME, false), Err(None));
        for units in [&[0xdc00][..], &[0x61, 0xd800], &[0], &[0x61, 0]] {
            assert_eq!(text(Ok(HSTRING::from_wide(units)), NAME, false), Err(None));
        }
        // A surrogate pair is valid and escaped, not dropped.
        let pair = HSTRING::from("\u{1f600}");
        assert_eq!(pair.len(), 2);
        assert_eq!(text(Ok(pair), 2, false), Ok("\\u{1f600}".to_owned()));
        assert_eq!(text(Err(fail(E_FAIL)), NAME, true), Err(Some(E_FAIL)));
    }

    #[test]
    fn an_empty_listing_is_complete() {
        let (code, out, err, calls) = run_steps(Vec::new(), unlimited());
        assert_eq!((code, out.as_str(), err.as_str()), (0, HEADER, ""));
        assert_eq!(
            calls,
            Calls {
                advance: 1,
                current: 0
            }
        );
    }

    #[test]
    fn source_failures_keep_the_header_and_never_look_empty() {
        let (code, out, err, calls) = run_steps(vec![Step::Advance(E_ACCESSDENIED)], unlimited());
        assert_eq!((code, out.as_str()), (2, HEADER));
        assert_eq!(
            err,
            "Stillwatch: incomplete package list: listing stopped at iteration \
             (error 0x80070005, access denied).\n"
        );
        assert_eq!(calls.current, 0);
        // Failures before iteration name their step.
        for (step, code, line) in [
            (
                "setup",
                HRESULT(0x8001010E_u32 as i32),
                "listing stopped at setup (error 0x8001010E)",
            ),
            (
                "activation",
                HRESULT(0x80040154_u32 as i32),
                "listing stopped at activation (error 0x80040154)",
            ),
            (
                "query",
                E_ACCESSDENIED,
                "listing stopped at query (error 0x80070005, access denied)",
            ),
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let exit = finish(
                pass(&mut out, |_| Ok(Report::stopped(step, code))),
                &mut err,
            );
            assert_eq!((exit, out.as_slice()), (2, HEADER.as_bytes()));
            assert_eq!(
                String::from_utf8(err).unwrap(),
                format!("Stillwatch: incomplete package list: {line}.\n")
            );
        }
    }

    #[test]
    fn an_iteration_failure_keeps_earlier_rows_without_retry() {
        for failure in [Step::Advance(E_UNEXPECTED), Step::Current(E_UNEXPECTED)] {
            let steps = vec![
                Step::Package(Ok(package("A", "1", [1, 0, 0, 0]))),
                failure,
                Step::Package(Ok(package("B", "1", [1, 0, 0, 0]))),
            ];
            let (code, out, err, _) = run_steps(steps, unlimited());
            assert_eq!(code, 2);
            assert_eq!(
                rows(&out),
                ["main\tA_1.0.0.0_x64__1\tA_1\tA\tCN=Example\t1\tx64\t\t1.0.0.0"]
            );
            assert_eq!(
                err,
                "Stillwatch: incomplete package list: listing stopped at iteration \
                 (error 0x8000FFFF).\n"
            );
        }
    }

    #[test]
    fn the_item_limit_counts_skips_and_never_reads_past_it() {
        let steps = |count: usize| {
            (0..count)
                .map(|i| {
                    if i == 0 {
                        Step::Package(Err(fail(E_FAIL)))
                    } else {
                        Step::Package(Ok(package("A", "1", [i as u16, 0, 0, 0])))
                    }
                })
                .collect::<Vec<_>>()
        };
        let limits = || Limits {
            items: 3,
            bytes: 1 << 20,
        };
        // Exactly at the limit, the end is found and the pass is complete
        // apart from the skip.
        let (code, out, err, calls) = run_steps(steps(3), limits());
        assert_eq!((code, rows(&out).len()), (2, 2));
        assert_eq!(
            err,
            "Stillwatch: incomplete package list: packages skipped = 1, \
             first package error 0x80004005.\n"
        );
        assert_eq!(
            calls,
            Calls {
                advance: 4,
                current: 3
            }
        );
        // One more package is detected by MoveNext but never read.
        let (code, out, err, calls) = run_steps(steps(5), limits());
        assert_eq!((code, rows(&out).len()), (2, 2));
        assert!(err.ends_with(", package limit reached.\n"), "{err}");
        assert_eq!(
            calls,
            Calls {
                advance: 4,
                current: 3
            }
        );
    }

    #[test]
    fn output_stops_before_a_row_would_pass_the_budget() {
        let row = "main\tA_1.0.0.0_x64__1\tA_1\tA\tCN=Example\t1\tx64\t\t1.0.0.0\n";
        let steps = || {
            (0..3)
                .map(|_| Step::Package(Ok(package("A", "1", [1, 0, 0, 0]))))
                .collect()
        };
        let exact = Limits {
            items: 100,
            bytes: row.len() * 3,
        };
        let (code, out, err, _) = run_steps(steps(), exact);
        assert_eq!((code, err.as_str()), (0, ""));
        assert_eq!(out, format!("{HEADER}{}", row.repeat(3)));
        let short = Limits {
            items: 100,
            bytes: row.len() * 3 - 1,
        };
        let (code, out, err, calls) = run_steps(steps(), short);
        assert_eq!(code, 2);
        assert_eq!(out, format!("{HEADER}{}", row.repeat(2)));
        assert_eq!(
            err,
            "Stillwatch: incomplete package list: output limit reached.\n"
        );
        // Nothing is read after the row that did not fit.
        assert_eq!(
            calls,
            Calls {
                advance: 3,
                current: 3
            }
        );
    }

    #[test]
    fn gaps_of_a_row_that_does_not_fit_are_not_counted() {
        let row = "main\tA_1.0.0.0_x64__1\tA_1\tA\tCN=Example\t1\tx64\t\t1.0.0.0\n";
        let mut gaps = package("A", "1", [1, 0, 0, 0]);
        gaps.version = Err(fail(E_ACCESSDENIED));
        // Skipped without a Windows error, so only the unlisted row has one.
        let mut skipped = package("A", "1", [1, 0, 0, 0]);
        skipped.names[0] = Ok(HSTRING::new());
        let steps = vec![
            Step::Package(Ok(skipped)),
            Step::Package(Ok(package("A", "1", [1, 0, 0, 0]))),
            Step::Package(Ok(gaps)),
        ];
        // Room for one full row plus all but the version of the next.
        let limits = Limits {
            items: 100,
            bytes: row.len() * 2 - "1.0.0.0".len() - 1,
        };
        let (code, out, err, _) = run_steps(steps, limits);
        assert_eq!(code, 2);
        assert_eq!(out, format!("{HEADER}{row}"));
        assert_eq!(
            err,
            "Stillwatch: incomplete package list: packages skipped = 1, output limit reached.\n"
        );
    }

    /// Output that accepts `left` bytes, then fails.
    struct Failing {
        left: usize,
    }

    impl Write for Failing {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.left == 0 {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            let n = buf.len().min(self.left);
            self.left -= n;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_output_failure_stops_at_once_and_exits_1() {
        // Closed before the header: Windows is never asked for packages.
        let (code, err, calls) = run_into(
            &mut Failing { left: 0 },
            vec![Step::Package(Ok(package("A", "1", [1, 0, 0, 0])))],
            unlimited(),
        );
        assert_eq!((code, err.as_str()), (1, WRITE_FAILED));
        assert_eq!(calls, Calls::default());
        // Closed during a row, even with gaps already counted.
        let (code, err, calls) = run_into(
            &mut Failing {
                left: HEADER.len() + 5,
            },
            vec![
                Step::Package(Err(fail(E_FAIL))),
                Step::Package(Ok(package("A", "1", [1, 0, 0, 0]))),
                Step::Package(Ok(package("B", "1", [1, 0, 0, 0]))),
            ],
            unlimited(),
        );
        assert_eq!((code, err.as_str()), (1, WRITE_FAILED));
        assert_eq!(
            calls,
            Calls {
                advance: 2,
                current: 2
            }
        );
    }
}

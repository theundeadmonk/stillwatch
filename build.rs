//! Embeds the package version in stillwatch.exe as a standard Windows
//! version resource, compiled with the Windows SDK resource compiler.
//!
//! Only native x86_64-pc-windows-msvc builds are supported. Every build of
//! the binary, including debug, check, clippy and test builds, needs the
//! compiler. Nothing here reads the environment for tool locations or uses
//! PATH, a shell or include files.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

const TRIPLE: &str = "x86_64-pc-windows-msvc";
/// The longest version string the Stillwatch reader keeps whole.
const MAX_VERSION: usize = 256;
const VS_FF_PRERELEASE: u32 = 0x2;
const REPAIR: &str = "install or repair the Windows SDK (Windows 10 or later), \
                      including its desktop C++ x64 tools, with the Visual Studio Installer";

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=Cargo.toml");

    let target = required("TARGET");
    let host = required("HOST");
    if target != TRIPLE || host != TRIPLE {
        fail(&format!(
            "stillwatch builds only natively on {TRIPLE}, not host {host} for target {target}"
        ));
    }

    let version = required("CARGO_PKG_VERSION");
    check_text(&version);
    let numbers = ["MAJOR", "MINOR", "PATCH"].map(|part| {
        let value = required(&format!("CARGO_PKG_VERSION_{part}"));
        value.parse::<u16>().unwrap_or_else(|_| {
            fail(&format!(
                "version part {part} is {value}, above the Windows limit of 65535"
            ))
        })
    });
    let prerelease = !required("CARGO_PKG_VERSION_PRE").is_empty();

    let out = PathBuf::from(
        env::var_os("OUT_DIR")
            .unwrap_or_else(|| fail("OUT_DIR is not set"))
            .into_string()
            .unwrap_or_else(|_| fail("OUT_DIR is not valid UTF-8")),
    );
    let rc = resource_compiler();

    let script = resource_script(&version, numbers, prerelease);
    fs::write(out.join("stillwatch.rc"), script)
        .unwrap_or_else(|error| fail(&format!("cannot write stillwatch.rc: {error}")));

    // Relative names under OUT_DIR as the working directory, no includes.
    let output = Command::new(&rc)
        .current_dir(&out)
        .args(["/nologo", "/x", "/fo", "stillwatch.res", "stillwatch.rc"])
        .output()
        .unwrap_or_else(|error| fail(&format!("cannot run {}: {error}", rc.display())));
    if !output.status.success() {
        fail(&format!(
            "{} failed with {}:\n{}{}",
            rc.display(),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    let res = out.join("stillwatch.res");
    let res = res
        .to_str()
        .unwrap_or_else(|| fail("the resource path is not valid UTF-8"));
    println!("cargo::rustc-link-arg-bin=stillwatch={res}");
}

fn required(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| fail(&format!("{name} is not set or not valid UTF-8")))
}

fn fail(message: &str) -> ! {
    panic!("stillwatch version resource: {message}");
}

/// Accepts what the resource script holds without escaping and the reader
/// shows whole: 1 to 256 ASCII letters, digits, dots, plus and minus signs.
fn check_text(version: &str) {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-');
    if version.is_empty() || version.len() > MAX_VERSION || !version.chars().all(allowed) {
        fail(&format!(
            "package version {version:?} must be 1 to {MAX_VERSION} ASCII letters, digits, '.', '+' or '-'"
        ));
    }
}

/// Finds rc.exe in the versioned x64 bin folder of the newest Windows 10 or
/// later SDK registered under KitsRoot10.
fn resource_compiler() -> PathBuf {
    // find-msvc-tools 0.1.18 lists first the bin folder it derives from the
    // registry's KitsRoot10 and the lexicographically highest 10.* lib folder
    // with a ucrt subfolder, for the host architecture. Later paths may come
    // from the environment and are not used. Recheck this order, and the
    // shape checks below, before changing the pinned version.
    let sdk = find_msvc_tools::find_windows_sdk(&required("CARGO_CFG_TARGET_ARCH"))
        .unwrap_or_else(|| fail(&format!("no Windows SDK was found; {REPAIR}")));
    let bin = sdk
        .path()
        .next()
        .unwrap_or_else(|| fail(&format!("the Windows SDK lists no tools folder; {REPAIR}")));
    if !versioned_x64_bin(bin) {
        fail(&format!(
            "unexpected Windows SDK tools folder {}; {REPAIR}",
            bin.display()
        ));
    }
    let rc = bin.join("rc.exe");
    if !rc.is_file() {
        fail(&format!("{} is missing; {REPAIR}", rc.display()));
    }
    rc
}

/// Checks for an absolute `...\bin\10.<version>\x64` folder.
fn versioned_x64_bin(bin: &Path) -> bool {
    fn name(path: Option<&Path>) -> Option<&str> {
        path?.file_name()?.to_str()
    }
    let version = bin.parent();
    bin.is_absolute()
        && name(Some(bin)) == Some("x64")
        && name(version).is_some_and(|v| {
            v.strip_prefix("10.").is_some_and(|rest| {
                !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.')
            })
        })
        && name(version.and_then(Path::parent)).is_some_and(|b| b.eq_ignore_ascii_case("bin"))
}

/// A self-contained ASCII resource script with one US English version
/// resource. The company is left empty, so no publisher is claimed.
fn resource_script(version: &str, [major, minor, patch]: [u16; 3], prerelease: bool) -> String {
    let flags = if prerelease { VS_FF_PRERELEASE } else { 0 };
    format!(
        r#"LANGUAGE 9, 1
1 VERSIONINFO
FILEVERSION {major}, {minor}, {patch}, 0
PRODUCTVERSION {major}, {minor}, {patch}, 0
FILEFLAGSMASK 0x3F
FILEFLAGS {flags:#x}
FILEOS 0x40004
FILETYPE 0x1
FILESUBTYPE 0x0
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904B0"
        BEGIN
            VALUE "CompanyName", ""
            VALUE "FileDescription", "Stillwatch"
            VALUE "FileVersion", "{version}"
            VALUE "InternalName", "stillwatch"
            VALUE "OriginalFilename", "stillwatch.exe"
            VALUE "ProductName", "Stillwatch"
            VALUE "ProductVersion", "{version}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#
    )
}

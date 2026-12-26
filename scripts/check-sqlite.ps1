# Checks the test-only SQLite build, then makes and checks the ordinary release
# build, which must not contain it. Run it with Windows PowerShell 5.1 from the
# repository root:
#
#   & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
#       -NoProfile -ExecutionPolicy RemoteSigned -File scripts\check-sqlite.ps1
#
# A release build of the tests replaces stillwatch.exe with one built with extra
# test-only features, at the same path. The ordinary build therefore runs last,
# and has to run again after any later release build of the tests.
#
# This guards against accidental changes to a known dependency. It does not look
# for SQLite code that was renamed or embedded some other way. The hashes and
# features below change only with the review described in Cargo.toml.

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$expectedFeatures = 'bundled bundled_bindings cc default min_sqlite_version_3_45_3 pkg-config vcpkg'
$expectedSources = @{
    'build.rs' = '7670a4019ca750bcfd54518a6d6d1d613ac0b5fd822146080dea35c293ae3db0'
    'sqlite3\sqlite3.c' = 'd16663a4682aed21b2e595c68d94758b94c1efba655636093cf18f12b4c1df5a'
    'sqlite3\sqlite3.h' = '40f64c4288bb9ec835d5f8926bfcbb610e715af625d4041a4d82beaaa3945ed6'
    'sqlite3\bindgen_bundled_version.rs' = '556fdb49f8941a13d70167aa60b3f41343868f438758a8aae07883d342a15965'
}

function Fail([string]$Message) {
    [Console]::Error.WriteLine("check-sqlite: $Message")
    exit 1
}

# Get-FileHash can be missing when PowerShell 7 starts Windows PowerShell.
function Get-Sha256([string]$Path) {
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    $hash = $sha256.ComputeHash([System.IO.File]::ReadAllBytes($Path))
    [System.BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
}

function Assert-Features([string]$Source, [string[]]$Features) {
    $actual = @($Features | Sort-Object) -join ' '
    if ($actual -cne $expectedFeatures) { Fail "unexpected libsqlite3-sys features in ${Source}: $actual" }
}

# Runs a cargo build command and returns its JSON messages.
function Invoke-CargoBuild([string[]]$Arguments) {
    $lines = @(& cargo @Arguments --locked --message-format=json)
    $code = $LASTEXITCODE
    $messages = @($lines | ForEach-Object { $_ | ConvertFrom-Json })
    if ($code -ne 0) {
        $messages | Where-Object { $_.reason -ceq 'compiler-message' } | Select-Object -Last 20 |
            ForEach-Object { [Console]::Error.WriteLine($_.message.rendered) }
        Fail "cargo $Arguments failed with exit code $code"
    }
    $messages
}

function Select-Artifact([object[]]$Messages, [string]$PackageId) {
    $Messages | Where-Object { $_.reason -ceq 'compiler-artifact' -and $_.package_id -ceq $PackageId }
}

function Invoke-Dumpbin([string]$Option, [string]$Path) {
    $lines = @(& $dumpbin /nologo $Option $Path)
    if ($LASTEXITCODE -ne 0) { Fail "dumpbin $Option failed with exit code $LASTEXITCODE for $Path" }
    $lines
}

function Assert-Imports([string]$Path) {
    $dlls = @(Invoke-Dumpbin '/dependents' $Path | Where-Object { $_ -match '^\s+\S.*\.dll\s*$' } |
        ForEach-Object { $_.Trim() })
    if ($dlls -notcontains 'KERNEL32.dll') { Fail "found no KERNEL32.dll import in $Path" }
    if ($dlls -match 'sqlite') { Fail "$Path imports SQLite: $($dlls -join ', ')" }
}

# Builds the SQLite test in one profile, inspects what was built, then runs it.
function Test-SqliteBuild([string]$BuildProfile, [string[]]$ProfileArguments) {
    $messages = @(Invoke-CargoBuild (@('test', '--test', 'sqlite_build', '--no-run') + $ProfileArguments))

    $libraries = @(Select-Artifact $messages $sqlite.id | Where-Object { $_.target.kind -ccontains 'lib' })
    if ($libraries.Count -ne 1) { Fail "expected one $BuildProfile libsqlite3-sys library, found $($libraries.Count)" }
    Assert-Features "the $BuildProfile build" $libraries[0].features

    $scripts = @($messages | Where-Object { $_.reason -ceq 'build-script-executed' -and $_.package_id -ceq $sqlite.id })
    if ($scripts.Count -ne 1) { Fail "expected one $BuildProfile libsqlite3-sys build script run, found $($scripts.Count)" }
    $archive = Join-Path $scripts[0].out_dir 'sqlite3.lib'
    $symbols = @(Invoke-Dumpbin '/linkermember:1' $archive | ForEach-Object { ($_.Trim() -split '\s+')[-1] })
    if ($symbols -cnotcontains 'sqlite3_open_v2') { Fail "found no sqlite3_open_v2 in $archive" }
    foreach ($loader in 'sqlite3_load_extension', 'sqlite3_enable_load_extension') {
        if ($symbols -ccontains $loader) {
            Fail "$archive has ${loader}: run from the repository root so that .cargo\config.toml applies"
        }
    }

    $tests = @(Select-Artifact $messages $root | Where-Object {
        $_.target.kind -ccontains 'test' -and $_.target.name -ceq 'sqlite_build' -and $_.executable })
    if ($tests.Count -ne 1) { Fail "expected one $BuildProfile sqlite_build test, found $($tests.Count)" }
    $exe = $tests[0].executable
    Assert-Imports $exe

    $output = @(& $exe --color never --test-threads=1)
    $code = $LASTEXITCODE
    $output
    if ($code -ne 0) { Fail "the $BuildProfile SQLite test failed with exit code $code" }
    $passed = @($output -cmatch '^test bundled_sqlite_has_restricted_settings \.\.\. ok$')
    $results = @($output -cmatch '^test result: ')
    if ($passed.Count -ne 1 -or $results.Count -ne 1 -or $results[0] -cnotmatch
        '^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; ') {
        Fail "expected exactly one passed $BuildProfile SQLite test"
    }
    Write-Output "SQLite $BuildProfile build passed: $exe sha256 $(Get-Sha256 $exe)"
}

# Read native output as UTF-8, for this process only. Cargo finds
# .cargo\config.toml from the working directory.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
Set-Location -LiteralPath (Join-Path $PSScriptRoot '..')

# Refuse variables that would change the build. LIBSQLITE3_FLAGS is safe to
# inherit because .cargo\config.toml replaces it.
$allowed = 'LIBSQLITE3_FLAGS', 'CARGO_TARGET_DIR', 'CARGO_BUILD_JOBS'
$denied = '^(.*SQLITE.*|_?CL_?|_?LINK_?|((HOST|TARGET)_)?(CC|CFLAGS|AR|ARFLAGS)(_.*)?|CRATE_CC_.*' +
    '|RUSTFLAGS|CARGO_ENCODED_RUSTFLAGS|RUSTC(_.*)?|CARGO_(BUILD|PROFILE|TARGET)_.*)$'
$overrides = @(Get-ChildItem Env: | ForEach-Object { $_.Name } |
    Where-Object { $_ -match $denied -and $allowed -notcontains $_ })
if ($overrides.Count -ne 0) { Fail "unset these build overrides first: $($overrides -join ', ')" }

$rustc = @(& rustc --version --verbose)
if ($LASTEXITCODE -ne 0) { Fail "rustc failed with exit code $LASTEXITCODE" }
if ($rustc -cnotcontains 'host: x86_64-pc-windows-msvc') { Fail 'needs the x86_64-pc-windows-msvc toolchain' }
$cargo = & cargo --version
if ($LASTEXITCODE -ne 0) { Fail "cargo failed with exit code $LASTEXITCODE" }

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$installs = @(& $vswhere -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath -utf8)
if ($LASTEXITCODE -ne 0) { Fail "vswhere failed with exit code $LASTEXITCODE" }
$tools = @($installs | ForEach-Object { Get-ChildItem -LiteralPath (Join-Path $_ 'VC\Tools\MSVC') -Directory } |
    Where-Object { $_.Name -as [version] } |
    Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'bin\Hostx64\x64\dumpbin.exe') -PathType Leaf } |
    Sort-Object { [version]$_.Name }, FullName)
if ($tools.Count -eq 0) { Fail 'found no x64 dumpbin.exe in the Visual Studio C++ tools' }
$dumpbin = Join-Path $tools[-1].FullName 'bin\Hostx64\x64\dumpbin.exe'
Write-Output "Using $($rustc[0]), $cargo and dumpbin $($tools[-1].Name)"

# The dependency graph: one SQLite package, used only by our own tests.
$json = & cargo metadata --format-version 1 --locked --filter-platform x86_64-pc-windows-msvc
if ($LASTEXITCODE -ne 0) { Fail "cargo metadata failed with exit code $LASTEXITCODE" }
$metadata = ($json -join "`n") | ConvertFrom-Json
$root = $metadata.resolve.root
if (-not $root) { Fail 'cargo metadata has no root package' }
$providers = @($metadata.packages | Where-Object { $_.links -eq 'sqlite3' -or $_.name -ceq 'libsqlite3-sys' })
if ($providers.Count -ne 1) { Fail "expected one SQLite package, found $($providers.Count)" }
$sqlite = $providers[0]
$identity = "$($sqlite.name) $($sqlite.version) $($sqlite.links) $($sqlite.source)"
if ($identity -cne 'libsqlite3-sys 0.41.0 sqlite3 registry+https://github.com/rust-lang/crates.io-index') {
    Fail "unexpected SQLite package: $identity"
}
$users = @(foreach ($node in $metadata.resolve.nodes) {
    foreach ($dependency in $node.deps) {
        if ($dependency.pkg -ceq $sqlite.id) {
            foreach ($kind in $dependency.dep_kinds) { "$($node.id) kind=$($kind.kind)" }
        }
    }
})
if ($users.Count -ne 1 -or $users[0] -cne "$root kind=dev") {
    Fail "only the tests may depend on libsqlite3-sys, found: $($users -join ', ')"
}
$nodes = @($metadata.resolve.nodes | Where-Object { $_.id -ceq $sqlite.id })
if ($nodes.Count -ne 1) { Fail "expected one resolved libsqlite3-sys, found $($nodes.Count)" }
Assert-Features 'cargo metadata' $nodes[0].features

$sourceRoot = Split-Path -Parent $sqlite.manifest_path
foreach ($file in $expectedSources.Keys) {
    $hash = Get-Sha256 (Join-Path $sourceRoot $file)
    if ($hash -cne $expectedSources[$file]) { Fail "unexpected SHA-256 of libsqlite3-sys ${file}: $hash" }
}

Test-SqliteBuild 'debug' @()
Test-SqliteBuild 'release' @('--release')

# The ordinary release build. Cargo also reports the artifacts it reuses.
$messages = @(Invoke-CargoBuild @('build', '--release'))
if (@(Select-Artifact $messages $sqlite.id).Count -ne 0) { Fail 'the ordinary release build uses libsqlite3-sys' }
$binaries = @(Select-Artifact $messages $root | Where-Object { $_.executable })
if ($binaries.Count -ne 1 -or $binaries[0].target.name -cne 'stillwatch' -or $binaries[0].target.kind -cnotcontains 'bin') {
    Fail "expected one stillwatch executable in the ordinary release build, found $($binaries.Count)"
}
$exe = $binaries[0].executable
$digest = Get-Sha256 $exe
Assert-Imports $exe

# Builds in debug only, so it must leave the release executable alone.
& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned `
    -File (Join-Path $PSScriptRoot 'check-version.ps1') -Path $exe
if ($LASTEXITCODE -ne 0) { Fail "check-version.ps1 failed with exit code $LASTEXITCODE" }
if ((Get-Sha256 $exe) -cne $digest) { Fail "$exe changed during the version check" }
Write-Output "Ordinary release build passed: $exe sha256 $digest"

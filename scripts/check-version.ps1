# Checks the Windows version resource of a built stillwatch.exe against the
# package version, without running the executable. Run it with Windows
# PowerShell 5.1 after cargo build --release --locked:
#
#   & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
#       -NoProfile -ExecutionPolicy RemoteSigned -File scripts\check-version.ps1
#
# Pass -Path to check another executable, such as one built with a target
# directory set in the environment or build configuration.

param([string]$Path)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    [Console]::Error.WriteLine("check-version: $Message")
    exit 1
}

# Read cargo output as UTF-8, for this process only.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$manifest = Join-Path $PSScriptRoot '..\Cargo.toml'

$json = & cargo metadata --format-version 1 --no-deps --locked --manifest-path $manifest
if ($LASTEXITCODE -ne 0) { Fail "cargo metadata failed with exit code $LASTEXITCODE" }
$metadata = ($json -join "`n") | ConvertFrom-Json
$packages = @($metadata.packages | Where-Object { $_.name -ceq 'stillwatch' })
if ($packages.Count -ne 1) { Fail "expected one stillwatch package, found $($packages.Count)" }
$version = [string]$packages[0].version

if ($Path) {
    $exe = [System.IO.Path]::GetFullPath($Path)
} else {
    $exe = Join-Path $metadata.target_directory 'release\stillwatch.exe'
}
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { Fail "$exe does not exist" }

$semver = '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$'
$match = [regex]::Match($version, $semver)
if (-not $match.Success) { Fail "unexpected package version $version" }
$expected = @([int]$match.Groups[1].Value, [int]$match.Groups[2].Value, [int]$match.Groups[3].Value, 0)
$prerelease = $match.Groups[4].Success

$info = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
$errors = @()
if ($info.FileVersion -cne $version) { $errors += "FileVersion is '$($info.FileVersion)'" }
if ($info.ProductVersion -cne $version) { $errors += "ProductVersion is '$($info.ProductVersion)'" }
$file = @($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
$product = @($info.ProductMajorPart, $info.ProductMinorPart, $info.ProductBuildPart, $info.ProductPrivatePart)
if (($file -join '.') -ne ($expected -join '.')) { $errors += "fixed file version is $($file -join '.')" }
if (($product -join '.') -ne ($expected -join '.')) { $errors += "fixed product version is $($product -join '.')" }
if ($info.ProductName -cne 'Stillwatch') { $errors += "ProductName is '$($info.ProductName)'" }
if (-not [string]::IsNullOrWhiteSpace($info.CompanyName)) { $errors += "CompanyName is '$($info.CompanyName)'" }
if ($info.IsPreRelease -ne $prerelease) { $errors += "prerelease flag is $($info.IsPreRelease)" }
if ($info.IsDebug) { $errors += 'debug flag is set' }
if ($errors.Count -ne 0) { Fail "$exe does not match package version ${version}: $($errors -join '; ')" }
Write-Output "FileVersionInfo matches $version in $exe"

# Read the same file with the Stillwatch reader. The variable is set for
# this process and the cargo it starts only.
$test = 'pe::tests::built_executable_has_package_version'
$env:STILLWATCH_VERSION_CHECK_EXE = $exe
$output = & cargo test --locked --manifest-path $manifest --bin stillwatch -- --exact --ignored $test
$code = $LASTEXITCODE
$output | ForEach-Object { Write-Output $_ }
if ($code -ne 0) { Fail "cargo test failed with exit code $code" }
$results = @($output | Where-Object { $_ -match '^test result: ' })
if ($results.Count -ne 1 -or $results[0] -notmatch '^test result: ok\. 1 passed; 0 failed; ') {
    Fail "expected exactly one passed test named $test"
}
Write-Output "Stillwatch reader matches $version in $exe"

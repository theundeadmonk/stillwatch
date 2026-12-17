# Stillwatch

A Windows x64 prototype that prints the PID and executable name of newly
started processes. It uses a real-time ETW session and stores no event history.

Build in an ordinary PowerShell terminal with stable Rust (MSVC target),
Visual Studio C++ Build Tools and the Windows SDK.

    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo build --release --locked

From an administrator PowerShell terminal in the repository, run:

    .\target\release\stillwatch.exe

In a second terminal, run cmd.exe /c exit and look for cmd.exe and its
PID in the listener within a few seconds. Press Ctrl+C, then restart to
confirm the session was released. If forced termination leaves a session,
verify no instance is running before using logman stop Stillwatch -ets.

Only new launches are shown. Missing or oversized image names appear as
unknown. Console output is synchronous and may lag during bursts.

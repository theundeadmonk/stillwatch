//! One pass over the calling account's own package registrations, indexed
//! by full name for `package_match`.
//!
//! This module is test-only. Its parent declares it behind `#[cfg(test)]`
//! and nothing in the monitor, the commands or the output uses it. It has
//! its own few WinRT setup lines so that `--packages` stays as it is.
//!
//! An index means that Windows finished one listing of the types in `TYPES`
//! without a known gap. It is not a snapshot of one moment, may already be
//! out of date and says nothing about the desktop user's account, a launch
//! or a file version. Each package's listed version goes along with its name
//! only so that `package_match` can check one against the other. Nothing is
//! retained between calls. A failure says only whether the caller was in doubt
//! or there was no complete list, never why.

use super::{Apartment, TYPES};
use crate::{
    package_identity::Version,
    package_match::{Flags, Index},
    package_scope::{current_thread_token, no_thread_token},
};
use windows::{
    ApplicationModel::{Package, PackageVersion},
    Management::Deployment::PackageManager,
    Win32::System::WinRT::RoActivateInstance,
    core::{HSTRING, Interface, Result, RuntimeName},
};

/// Why one call has no index. It carries no Windows error and no package data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReadFailure {
    /// Neither check put the caller in doubt, but there is no complete list.
    /// This does not say whether another call could get one.
    Unavailable,
    /// The thread had a token, or a check could not rule one out, before or
    /// after the listing. A later clean check does not undo this.
    CallerUncertain,
}

/// A complete index, even an empty one, or why there is none.
pub(super) type Listing = std::result::Result<Index, ReadFailure>;

/// Lists the packages of this process's own account once.
///
/// The process and thread must keep their security context during the call.
/// The thread is checked only before and after the listing, which cannot prove
/// that, and a changed primary token goes unnoticed.
pub(super) fn read_own() -> Listing {
    scoped(current_thread_token, enumerate)
}

/// Runs `enumerate` once if `probe` first shows that the thread has no token,
/// then requires the same again whatever came of it. A token that did open is
/// closed at once.
fn scoped<T>(
    mut probe: impl FnMut() -> Result<T>,
    enumerate: impl FnOnce() -> Option<Index>,
) -> Listing {
    if !no_thread_token(probe()) {
        return Err(ReadFailure::CallerUncertain);
    }
    let index = enumerate();
    // Before looking at the index, as doubt overrides a failed listing too.
    if !no_thread_token(probe()) {
        return Err(ReadFailure::CallerUncertain);
    }
    index
        .filter(Index::is_complete)
        .ok_or(ReadFailure::Unavailable)
}

/// Every Windows error becomes `None` where it occurs, so no error object
/// outlives the apartment. Both are gone when this returns.
fn enumerate() -> Option<Index> {
    // Declared before every WinRT object, so it is dropped after all of them.
    let _apartment = Apartment::enter().ok()?;
    // SAFETY: the class name is a valid string and this thread is in the
    // multithreaded apartment. As in `query`, direct activation avoids the
    // generated constructor's fallback to loading a DLL itself.
    let manager = unsafe { RoActivateInstance(&HSTRING::from(PackageManager::NAME)) }
        .and_then(|instance| instance.cast::<PackageManager>())
        .ok()?;
    // A null user SID means the calling user.
    let packages = manager
        .FindPackagesByUserSecurityIdWithPackageTypes(&HSTRING::new(), TYPES)
        .ok()?;
    let cursor = packages.First().ok()?;
    let mut first = true;
    Index::read(
        || {
            if std::mem::take(&mut first) {
                cursor.HasCurrent().ok()
            } else {
                cursor.MoveNext().ok()
            }
        },
        || record(&cursor.Current().ok()?),
    )
}

/// Reads only the full name, version and type flags of `package`, the first
/// two from one identity object. An unreadable version or flag stays unknown;
/// an unreadable name is `None`.
fn record(package: &Package) -> Option<(HSTRING, Option<Version>, Flags)> {
    let id = package.Id().ok()?;
    let full_name = id.FullName().ok()?;
    let version = id.Version().ok().map(components);
    let flags = [
        package.IsFramework().ok(),
        package.IsBundle().ok(),
        package.IsResourcePackage().ok(),
        package.IsOptional().ok(),
    ];
    Some((full_name, version, flags))
}

fn components(version: PackageVersion) -> Version {
    [
        version.Major,
        version.Minor,
        version.Build,
        version.Revision,
    ]
}

#[cfg(test)]
mod tests {
    use super::{ReadFailure::*, *};
    use crate::{
        package_match::{Pass, Row},
        package_scope::require_unelevated,
    };
    use std::cell::RefCell;
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_CANT_OPEN_ANONYMOUS, ERROR_INVALID_HANDLE, ERROR_NO_TOKEN,
        WIN32_ERROR,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step {
        Probe,
        /// An opened token was closed.
        Close,
        List,
    }
    use Step::*;

    /// A generated token that opened.
    struct Token<'a>(&'a RefCell<Vec<Step>>);

    impl Drop for Token<'_> {
        fn drop(&mut self) {
            self.0.borrow_mut().push(Close);
        }
    }

    type Supply = fn() -> Option<Index>;

    /// One package listed twice, with nothing else known about it.
    fn repeated() -> Option<Index> {
        let name: Vec<u16> = "Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe"
            .encode_utf16()
            .collect();
        let row = || Row {
            full_name: Some(&name),
            version: None,
            flags: [None; 4],
        };
        Some(Index::new(Pass::Finished, &[row(), row()]))
    }

    /// Every pair of checks around every kind of listing. Clean calls also
    /// follow refused ones here, which must not matter.
    #[test]
    fn only_two_missing_thread_tokens_let_a_listing_count() {
        // `None` is a token that opened.
        const PROBES: [Option<WIN32_ERROR>; 5] = [
            Some(ERROR_NO_TOKEN),
            None,
            Some(ERROR_ACCESS_DENIED),
            Some(ERROR_CANT_OPEN_ANONYMOUS),
            Some(ERROR_INVALID_HANDLE),
        ];
        // What each supplies, and whether a clean call then has any entries.
        let listings: [(Supply, _); 4] = [
            (|| Some(Index::new(Pass::Finished, &[])), Ok(false)),
            (repeated, Ok(true)),
            (|| None, Err(Unavailable)),
            (
                || Some(Index::new(Pass::Interrupted, &[])),
                Err(Unavailable),
            ),
        ];
        for (case, (listing, clean)) in listings.into_iter().enumerate() {
            for entry in PROBES {
                for exit in PROBES {
                    let log = RefCell::new(Vec::new());
                    let mut probes = [entry, exit].into_iter();
                    let probe = || {
                        log.borrow_mut().push(Probe);
                        match probes.next().expect("at most two checks") {
                            Some(status) => Err(status.to_hresult().into()),
                            None => Ok(Token(&log)),
                        }
                    };
                    let result = scoped(probe, || {
                        log.borrow_mut().push(List);
                        listing()
                    });

                    let (steps, expected): (&[Step], _) = match (entry, exit) {
                        (Some(ERROR_NO_TOKEN), Some(ERROR_NO_TOKEN)) => {
                            (&[Probe, List, Probe], clean)
                        }
                        (Some(ERROR_NO_TOKEN), None) => {
                            (&[Probe, List, Probe, Close], Err(CallerUncertain))
                        }
                        (Some(ERROR_NO_TOKEN), _) => (&[Probe, List, Probe], Err(CallerUncertain)),
                        (None, _) => (&[Probe, Close], Err(CallerUncertain)),
                        _ => (&[Probe], Err(CallerUncertain)),
                    };
                    let found = result.map(|index| index.has_entries());
                    assert_eq!(found, expected, "listing {case}, {entry:?}, {exit:?}");
                    assert_eq!(*log.borrow(), steps, "listing {case}, {entry:?}, {exit:?}");
                }
            }
        }
    }

    #[test]
    fn listed_version_components_keep_their_order() {
        let version = PackageVersion {
            Major: 1,
            Minor: 2,
            Build: 32768,
            Revision: 65535,
        };
        assert_eq!(components(version), [1, 2, 32768, 65535]);
    }

    /// Reads real package registrations, so it is opt-in. One agreeing
    /// version shows only that the check works, not that all rows agree.
    #[test]
    #[ignore = "reads the calling account's package list, unelevated accounts with packages only"]
    fn own_package_list_is_complete() {
        require_unelevated();
        let index = read_own().expect("no complete package list");
        assert!(index.has_entries(), "an empty package list");
        let agrees = index.has_agreeing_version();
        assert!(agrees, "no listed version agrees with its full name");
    }
}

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
//! retained between calls, and a failure says only that there is no index.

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

/// Lists the packages of this process's own account once, or `None` if the
/// thread may be impersonating or the pass had any known gap.
///
/// The process and thread must keep their security context during the call,
/// which checks it only on entry.
fn read_own() -> Option<Index> {
    unless_impersonating(current_thread_token(), enumerate)
}

/// Runs `enumerate` only if `probe` shows that the thread has no token. A
/// token that did open is closed first.
fn unless_impersonating<T>(
    probe: Result<T>,
    enumerate: impl FnOnce() -> Option<Index>,
) -> Option<Index> {
    if no_thread_token(probe) {
        enumerate()
    } else {
        None
    }
}

/// Every Windows error becomes `None` where it occurs, so no error object
/// outlives the apartment.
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
    use super::*;
    use crate::package_scope::require_unelevated;
    use windows::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_CANT_OPEN_ANONYMOUS, ERROR_INVALID_HANDLE, ERROR_NO_TOKEN,
    };

    #[test]
    fn only_a_missing_thread_token_reaches_the_enumeration() {
        for refused in [
            Ok(()),
            Err(ERROR_ACCESS_DENIED),
            Err(ERROR_CANT_OPEN_ANONYMOUS),
            Err(ERROR_INVALID_HANDLE),
        ] {
            let probe = refused.map_err(|status| status.to_hresult().into());
            let index = unless_impersonating(probe, || panic!("enumerated after a refusal"));
            assert!(index.is_none());
        }
        let no_token = || Err::<(), _>(ERROR_NO_TOKEN.to_hresult().into());
        let empty = || Index::read(|| Some(false), || None::<(HSTRING, _, _)>);
        assert!(unless_impersonating(no_token(), empty).is_some());
        assert!(unless_impersonating(no_token(), || None).is_none());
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
        let index = read_own();
        let complete = index.as_ref().is_some_and(|index| index.has_entries());
        assert!(complete, "no complete and nonempty package list");
        let agrees = index.is_some_and(|index| index.has_agreeing_version());
        assert!(agrees, "no listed version agrees with its full name");
    }
}

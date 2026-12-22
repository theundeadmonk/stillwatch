//! Invalidating a stored package pass when Windows reports a change to the
//! calling account's packages.
//!
//! This module is test-only. Its parent declares it behind `#[cfg(test)]`
//! and nothing in the monitor, the commands or the output uses it. It lists
//! no packages itself and reads nothing about a reported change.
//!
//! Every notification is only a hint to discard the pass. Windows may send
//! one early, late, repeatedly or never, so an answer still describes one
//! past listing and never current registration, and only the age limit bounds
//! a missed change.

use super::Apartment;
use crate::{
    package_freshness::{Answer, Gate, Rejection, Signal},
    package_identity::Identity,
    package_match::Index,
    package_scope::{current_thread_token, no_thread_token},
};
use windows::{
    ApplicationModel::{IPackageCatalogStatics, PackageCatalog},
    Foundation::TypedEventHandler,
    Win32::System::WinRT::RoGetActivationFactory,
    core::{HSTRING, Interface, RuntimeName},
};

/// The subscribed events, in registration order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Installing,
    Updating,
    Uninstalling,
    StatusChanged,
    Staging,
}

const KINDS: [Kind; 5] = [
    Kind::Installing,
    Kind::Updating,
    Kind::Uninstalling,
    Kind::StatusChanged,
    Kind::Staging,
];

/// Whether every registration that was made was also removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cleanup {
    Clean,
    /// At least one removal failed, so Windows may still hold its handler.
    /// That handler reaches only a stopped signal.
    Incomplete,
}

/// One gate and the subscription that invalidates it, both on this thread.
///
/// The caller must keep the thread's security context for the whole lifetime
/// and close this if that is ever in doubt. Dropping it cleans up the same
/// way without a report.
pub struct Watch<C, E: Events = OwnCatalog> {
    // Dropped in this order, so the apartment inside the events goes last.
    gate: Gate<C>,
    subscription: Subscription<E>,
}

impl<C: FnMut() -> Option<u64>> Watch<C> {
    /// Subscribes to the calling account's package changes, with an empty
    /// gate. `max_age` and `clock` are as in `Gate::new`. On any failure
    /// there is no watch, and the error says only whether what had been
    /// registered was removed.
    pub fn open(max_age: u64, clock: C) -> Result<Self, Cleanup> {
        Self::start(max_age, clock, current_thread_token, OwnCatalog::open)
    }
}

impl<C: FnMut() -> Option<u64>, E: Events> Watch<C, E> {
    /// Runs `open` only for a usable age limit and if `probe` then shows that
    /// the thread has no token.
    fn start<T>(
        max_age: u64,
        clock: C,
        probe: impl FnOnce() -> windows::core::Result<T>,
        open: impl FnOnce() -> Option<E>,
    ) -> Result<Self, Cleanup> {
        let (gate, signal) = Gate::new(max_age, clock).ok_or(Cleanup::Clean)?;
        if !no_thread_token(probe()) {
            return Err(Cleanup::Clean);
        }
        let events = open().ok_or(Cleanup::Clean)?;
        let subscription = Subscription::attach(events, signal)?;
        Ok(Self { gate, subscription })
    }

    /// As `Gate::refresh`. `supply` must also list this same account.
    pub fn refresh(&mut self, supply: impl FnOnce() -> Option<Index>) -> Result<(), Rejection> {
        self.gate.refresh(supply)
    }

    /// As `Gate::lookup`.
    pub fn lookup(&mut self, identity: &Identity) -> Result<Answer, Rejection> {
        self.gate.lookup(identity)
    }

    /// Stops the gate, then removes every registration.
    pub fn close(mut self) -> Cleanup {
        self.subscription.detach()
    }
}

/// Where the notifications come from: Windows, or a script in tests. Neither
/// method may keep or report an error object. Only this module can start a
/// `Watch` on one.
pub trait Events {
    /// Makes each `kind` event call `signal.change()` and returns the token
    /// that removes it. Any number is a valid token.
    fn register(&self, kind: Kind, signal: &Signal) -> Option<i64>;

    /// Removes one registration. False if that failed.
    fn remove(&self, kind: Kind, token: i64) -> bool;
}

/// Owns the registrations made so far and stops their signal before removing
/// them, including after a partial setup or a panic.
struct Subscription<E: Events> {
    events: E,
    signal: Signal,
    /// A token identifies a registration only together with its kind.
    attached: Vec<(Kind, i64)>,
}

impl<E: Events> Subscription<E> {
    /// Registers all of `KINDS`, or none if one fails.
    fn attach(events: E, signal: Signal) -> Result<Self, Cleanup> {
        let mut subscription = Self {
            events,
            signal,
            attached: Vec::with_capacity(KINDS.len()),
        };
        for kind in KINDS {
            match subscription.events.register(kind, &subscription.signal) {
                Some(token) => subscription.attached.push((kind, token)),
                None => return Err(subscription.detach()),
            }
        }
        Ok(subscription)
    }

    /// Tries each removal once, newest first. A second call finds none left.
    /// Handlers still running are not waited for.
    fn detach(&mut self) -> Cleanup {
        self.signal.stop();
        let mut cleanup = Cleanup::Clean;
        while let Some((kind, token)) = self.attached.pop() {
            if !self.events.remove(kind, token) {
                cleanup = Cleanup::Incomplete;
            }
        }
        cleanup
    }
}

impl<E: Events> Drop for Subscription<E> {
    fn drop(&mut self) {
        self.detach();
    }
}

/// The calling account's catalog. Windows errors become `None` or false where
/// they occur, so no error object outlives the apartment.
pub struct OwnCatalog {
    // Dropped in this order.
    catalog: PackageCatalog,
    _apartment: Apartment,
}

impl OwnCatalog {
    fn open() -> Option<Self> {
        let apartment = Apartment::enter().ok()?;
        let catalog = open_for_current_user()?;
        Some(Self {
            catalog,
            _apartment: apartment,
        })
    }
}

impl Events for OwnCatalog {
    fn register(&self, kind: Kind, signal: &Signal) -> Option<i64> {
        let catalog = &self.catalog;
        match kind {
            Kind::Installing => catalog.PackageInstalling(&handler(signal)),
            Kind::Updating => catalog.PackageUpdating(&handler(signal)),
            Kind::Uninstalling => catalog.PackageUninstalling(&handler(signal)),
            Kind::StatusChanged => catalog.PackageStatusChanged(&handler(signal)),
            Kind::Staging => catalog.PackageStaging(&handler(signal)),
        }
        .ok()
    }

    fn remove(&self, kind: Kind, token: i64) -> bool {
        let catalog = &self.catalog;
        match kind {
            Kind::Installing => catalog.RemovePackageInstalling(token),
            Kind::Updating => catalog.RemovePackageUpdating(token),
            Kind::Uninstalling => catalog.RemovePackageUninstalling(token),
            Kind::StatusChanged => catalog.RemovePackageStatusChanged(token),
            Kind::Staging => catalog.RemovePackageStaging(token),
        }
        .is_ok()
    }
}

/// A handler that only reports a change. Windows may call it on any thread,
/// during setup and after removal, so it holds nothing but the signal and
/// ignores both arguments, which may be null.
fn handler<A: windows::core::RuntimeType + 'static>(
    signal: &Signal,
) -> TypedEventHandler<PackageCatalog, A> {
    let signal = signal.clone();
    TypedEventHandler::new(move |_, _| {
        signal.change();
        Ok(())
    })
}

/// `PackageCatalog::OpenForCurrentUser` without the generated method's
/// fallback to loading a DLL itself. The caller must be in an apartment.
fn open_for_current_user() -> Option<PackageCatalog> {
    let class = HSTRING::from(PackageCatalog::NAME);
    // SAFETY: the class name is a valid string, and `factory` was queried for
    // the interface whose method table is used and stays alive for the call.
    // The method takes only a place for its result, which is valid and null.
    // On success it stores one owned reference to a `PackageCatalog`, adopted
    // here once. After an error or a null result nothing is adopted.
    unsafe {
        let factory: IPackageCatalogStatics = RoGetActivationFactory(&class).ok()?;
        let mut catalog = std::ptr::null_mut();
        (factory.vtable().OpenForCurrentUser)(factory.as_raw(), &mut catalog)
            .ok()
            .ok()?;
        (!catalog.is_null()).then(|| PackageCatalog::from_raw(catalog))
    }
}

#[cfg(test)]
mod tests {
    use super::{Cleanup::*, *};
    use crate::{
        package_freshness::{Answer::NotListed, Rejection::*},
        package_identity::{Outcome, Source, full_name},
        package_match::Pass,
        package_scope::require_unelevated,
    };
    use std::{
        cell::RefCell,
        marker::PhantomData,
        panic::{AssertUnwindSafe, catch_unwind},
        rc::Rc,
    };
    use windows::{
        ApplicationModel::{
            PackageInstallingEventArgs, PackageStagingEventArgs, PackageStatusChangedEventArgs,
            PackageUninstallingEventArgs, PackageUpdatingEventArgs,
        },
        Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NO_TOKEN},
    };

    /// Zero, repeated and negative tokens are all valid.
    const TOKENS: [i64; 5] = [0, 0, 7, -1, 7];

    type Clock = fn() -> Option<u64>;
    const CLOCK: Clock = || Some(1);

    fn no_token() -> windows::core::Result<()> {
        Err(ERROR_NO_TOKEN.to_hresult().into())
    }

    fn empty() -> Option<Index> {
        Some(Index::new(Pass::Finished, &[]))
    }

    fn key() -> Identity {
        let name: Vec<u16> = "Contoso.Example_1.2.3.4_x64__8wekyb3d8bbwe\0"
            .encode_utf16()
            .collect();
        Identity {
            source: Source::Event,
            outcome: Outcome::Present(full_name(&name).expect("a valid name")),
        }
    }

    /// How one registration ends.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Setup {
        Accepted,
        Fails(Kind),
        Panics(Kind),
    }
    use Setup::*;

    /// A scripted event source, shared with the test so its record outlives
    /// the subscription.
    #[derive(Clone)]
    struct Fake(Rc<RefCell<Script>>);

    struct Script {
        setup: Setup,
        /// Whether each kind's removal fails.
        stuck: [bool; 5],
        /// Whether every handler is called during each registration and
        /// removal.
        noisy: bool,
        /// Every accepted registration, kept after its removal as Windows may
        /// keep one that is still running.
        handlers: Vec<(Kind, i64, Signal)>,
        removed: Vec<(Kind, i64)>,
        /// A gate on the same signal, which every removal must find stopped.
        gate: Option<Gate<Clock>>,
    }

    impl Fake {
        fn new(setup: Setup, stuck: [bool; 5], noisy: bool) -> Self {
            Self(Rc::new(RefCell::new(Script {
                setup,
                stuck,
                noisy,
                handlers: Vec::new(),
                removed: Vec::new(),
                gate: None,
            })))
        }

        fn quiet() -> Self {
            Self::new(Accepted, [false; 5], false)
        }

        fn watch(&self) -> Result<Watch<Clock, Self>, Cleanup> {
            Watch::start(10, CLOCK, no_token, || Some(self.clone()))
        }

        fn send(&self, kind: Kind) {
            for (_, _, signal) in self.0.borrow().handlers.iter().filter(|h| h.0 == kind) {
                signal.change();
            }
        }

        /// Requires exactly the first `count` registrations, each removed
        /// once with its own token, newest first.
        fn assert_removed(&self, count: usize) {
            let script = self.0.borrow();
            let mut expected: Vec<_> = KINDS.into_iter().zip(TOKENS).take(count).collect();
            let registered = script.handlers.iter().map(|h| (h.0, h.1));
            assert_eq!(registered.collect::<Vec<_>>(), expected);
            expected.reverse();
            assert_eq!(script.removed, expected);
        }
    }

    impl Script {
        fn call_handlers(&self) {
            if self.noisy {
                self.handlers.iter().for_each(|h| h.2.change());
            }
        }
    }

    impl Events for Fake {
        fn register(&self, kind: Kind, signal: &Signal) -> Option<i64> {
            let mut script = self.0.borrow_mut();
            if script.setup == Fails(kind) {
                return None;
            }
            assert!(script.setup != Panics(kind), "a scripted panic");
            let token = TOKENS[kind as usize];
            script.handlers.push((kind, token, signal.clone()));
            script.call_handlers();
            Some(token)
        }

        fn remove(&self, kind: Kind, token: i64) -> bool {
            let mut script = self.0.borrow_mut();
            script.call_handlers();
            if let Some(gate) = &mut script.gate {
                assert_eq!(gate.lookup(&key()), Err(Stopped));
            }
            script.removed.push((kind, token));
            !script.stuck[kind as usize]
        }
    }

    #[test]
    fn every_registration_is_removed_once_after_the_stop() {
        let setups = KINDS.map(Fails).into_iter().chain([Accepted]);
        for (count, setup) in setups.enumerate() {
            for stuck in 0..1 << KINDS.len() {
                let stuck: [bool; 5] = std::array::from_fn(|kind| stuck & (1 << kind) != 0);
                let expected = if stuck[..count].contains(&true) {
                    Incomplete
                } else {
                    Clean
                };
                for noisy in [false, true] {
                    let case = format!("{setup:?} {stuck:?} {noisy}");
                    let fake = Fake::new(setup, stuck, noisy);
                    let (mut gate, signal) = Gate::new(10, CLOCK).unwrap();
                    assert_eq!(gate.refresh(empty), Ok(()));
                    fake.0.borrow_mut().gate = Some(gate);
                    let cleanup = match Subscription::attach(fake.clone(), signal) {
                        Ok(mut subscription) => {
                            assert_eq!(setup, Accepted);
                            assert!(fake.0.borrow().removed.is_empty(), "{case}");
                            // Its drop then has nothing left to remove.
                            subscription.detach()
                        }
                        Err(cleanup) => {
                            assert_ne!(setup, Accepted);
                            cleanup
                        }
                    };
                    assert_eq!(cleanup, expected, "{case}");
                    fake.assert_removed(count);
                    let gate = fake.0.borrow_mut().gate.take();
                    assert_eq!(gate.unwrap().lookup(&key()), Err(Stopped), "{case}");

                    // The owner reports the same, and none is left on failure.
                    let fake = Fake::new(setup, stuck, noisy);
                    let cleanup = match fake.watch() {
                        Ok(watch) => watch.close(),
                        Err(cleanup) => cleanup,
                    };
                    assert_eq!(cleanup, expected, "{case}");
                    fake.assert_removed(count);
                }
            }
        }
    }

    #[test]
    fn a_drop_or_panic_removes_what_was_registered() {
        for stuck in [false, true] {
            let fake = Fake::new(Accepted, [stuck; 5], false);
            drop(fake.watch());
            fake.assert_removed(5);

            for (count, kind) in KINDS.into_iter().enumerate() {
                let fake = Fake::new(Panics(kind), [stuck; 5], false);
                assert!(catch_unwind(AssertUnwindSafe(|| fake.watch())).is_err());
                fake.assert_removed(count);
            }
        }
    }

    #[test]
    fn a_change_of_any_kind_discards_only_its_own_pass() {
        let old = Fake::new(Accepted, [false; 5], true);
        let mut watch = old.watch().ok().unwrap();
        // Changes during setup neither fill the gate nor block a refresh.
        assert_eq!(watch.lookup(&key()), Err(Unavailable));
        for kind in KINDS {
            assert_eq!(watch.refresh(empty), Ok(()));
            assert_eq!(watch.lookup(&key()), Ok(NotListed));
            old.send(kind);
            assert_eq!(watch.lookup(&key()), Err(Unavailable), "{kind:?}");
        }
        assert_eq!(watch.close(), Clean);

        let mut watch = Fake::quiet().watch().ok().unwrap();
        assert_eq!(watch.lookup(&key()), Err(Unavailable));
        assert_eq!(watch.refresh(empty), Ok(()));
        KINDS.into_iter().for_each(|kind| old.send(kind));
        assert_eq!(watch.lookup(&key()), Ok(NotListed));
    }

    /// Calls the handlers given to Windows, without a catalog.
    #[test]
    fn each_typed_handler_accepts_nulls_and_discards_the_pass() {
        macro_rules! invoke {
            ($args:ty) => {
                |signal| handler::<$args>(signal).Invoke(None::<&PackageCatalog>, None::<&$args>)
            };
        }
        let handlers: [fn(&Signal) -> windows::core::Result<()>; 5] = [
            invoke!(PackageInstallingEventArgs),
            invoke!(PackageUpdatingEventArgs),
            invoke!(PackageUninstallingEventArgs),
            invoke!(PackageStatusChangedEventArgs),
            invoke!(PackageStagingEventArgs),
        ];
        let (mut gate, signal) = Gate::new(10, CLOCK).unwrap();
        for (kind, invoke) in KINDS.into_iter().zip(handlers) {
            assert_eq!(gate.refresh(empty), Ok(()), "{kind:?}");
            assert_eq!(gate.lookup(&key()), Ok(NotListed), "{kind:?}");
            assert!(invoke(&signal).is_ok(), "{kind:?}");
            assert_eq!(gate.lookup(&key()), Err(Unavailable), "{kind:?}");
        }
        // The last change did not stop the gate either.
        assert_eq!(gate.refresh(empty), Ok(()));
        assert_eq!(gate.lookup(&key()), Ok(NotListed));
    }

    #[test]
    fn setup_is_refused_before_the_catalog_is_opened() {
        let unopened = || -> Option<Fake> { panic!("opened after a refusal") };
        let unprobed = || -> windows::core::Result<()> { panic!("probed without an age limit") };
        let refused = Watch::start(0, CLOCK, unprobed, unopened);
        assert_eq!(refused.err(), Some(Clean));
        // `package_scope` and `reader` cover the other token errors.
        for probe in [Ok(()), Err(ERROR_ACCESS_DENIED.to_hresult().into())] {
            let refused = Watch::start(10, CLOCK, || probe, unopened);
            assert_eq!(refused.err(), Some(Clean));
        }
        let refused = Watch::start(10, CLOCK, no_token, || None::<Fake>);
        assert_eq!(refused.err(), Some(Clean));
    }

    /// `Probe::<T>::SEND` is the inherent constant if `T` is `Send`, and the
    /// trait's otherwise. The same goes for `SYNC`.
    struct Probe<T>(PhantomData<T>);

    impl<T: Send> Probe<T> {
        const SEND: bool = true;
    }

    impl<T: Sync> Probe<T> {
        const SYNC: bool = true;
    }

    trait Otherwise {
        const SEND: bool = false;
        const SYNC: bool = false;
    }

    impl<T> Otherwise for Probe<T> {}

    /// An event source that could itself move between threads.
    struct Movable;

    impl Events for Movable {
        fn register(&self, _: Kind, _: &Signal) -> Option<i64> {
            None
        }

        fn remove(&self, _: Kind, _: i64) -> bool {
            true
        }
    }

    /// Checked by the compiler. The clock and the source are movable, so only
    /// the gate itself can bind the last two to a thread.
    const _: () = {
        assert!(Probe::<Signal>::SEND && Probe::<Signal>::SYNC);
        assert!(Probe::<Clock>::SEND && Probe::<Clock>::SYNC);
        assert!(Probe::<Subscription<Movable>>::SEND && Probe::<Subscription<Movable>>::SYNC);
        assert!(!Probe::<Gate<Clock>>::SEND && !Probe::<Gate<Clock>>::SYNC);
        assert!(!Probe::<Watch<Clock, Movable>>::SEND && !Probe::<Watch<Clock, Movable>>::SYNC);
        assert!(!Probe::<Watch<Clock>>::SEND && !Probe::<Watch<Clock>>::SYNC);
    };

    /// Subscribes to real package changes, so it is opt-in. It lists nothing
    /// and allows for changes while it runs.
    #[test]
    #[ignore = "subscribes to the calling account's package changes, unelevated accounts only"]
    fn own_catalog_subscribes_and_unsubscribes() {
        require_unelevated();
        for _ in 0..2 {
            let watch = Watch::open(10, CLOCK);
            assert!(watch.is_ok(), "no subscription");
            let mut watch = watch.ok().unwrap();
            assert_eq!(watch.lookup(&key()), Err(Unavailable));
            assert_ne!(watch.refresh(empty), Err(Stopped));
            assert_ne!(watch.lookup(&key()), Err(Stopped));
            assert_eq!(watch.close(), Clean);
        }
    }
}

//! Hints from Windows that app packages may have changed: events in the log of its
//! deployment service. Only that there was one counts. Its content is never read.
//!
//! Windows may still call back after a subscription was closed, so the callback uses
//! nothing but statics, which live as long as the process.

use super::{event, packages::Deployment};
use crate::packages::{Apartment, Listed, visit};
use std::{
    ffi::c_void,
    os::windows::io::{AsRawHandle, OwnedHandle},
    ptr::without_provenance,
    sync::{
        OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
    },
};
use windows::{
    Win32::{
        Foundation::HANDLE,
        System::{EventLog::*, Threading::SetEvent},
    },
    core::{Owned, PCWSTR, Result, w},
};

const CHANNEL: PCWSTR = w!("Microsoft-Windows-AppXDeploymentServer/Operational");

/// Set by each callback, and reset by the wait that it ends.
static WAKE: OnceLock<OwnedHandle> = OnceLock::new();
static HINTS: AtomicU64 = AtomicU64::new(0);
/// The number of the newest subscription that an error was reported for.
static FAILED: AtomicUsize = AtomicUsize::new(0);
/// The number of the last subscription. The first one has number 1.
static SUBSCRIPTIONS: AtomicUsize = AtomicUsize::new(0);

/// The event that is set after each hint and error.
pub fn wake() -> Result<&'static OwnedHandle> {
    if let Some(wake) = WAKE.get() {
        return Ok(wake);
    }
    let wake = event(false)?;
    Ok(WAKE.get_or_init(|| wake))
}

/// `number` is that of the subscription, not a pointer.
unsafe extern "system" fn hint(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    number: *const c_void,
    _: EVT_HANDLE,
) -> u32 {
    if action == EvtSubscribeActionDeliver {
        HINTS.fetch_add(1, SeqCst);
    } else {
        // A late error of an earlier subscription says nothing about the present one.
        FAILED.fetch_max(number.addr(), SeqCst);
    }
    if let Some(wake) = WAKE.get() {
        // The event is never closed.
        let _ = unsafe { SetEvent(HANDLE(wake.as_raw_handle())) };
    }
    0
}

/// The packages of the account running this process. Only for one thread, whose
/// apartment is kept so that it is not set up again for each list.
pub struct Deployments {
    _apartment: Option<Apartment>,
}

impl Deployments {
    /// If this fails to enter the apartment, so does each list, which is retried.
    pub fn new() -> Self {
        Self {
            _apartment: Apartment::enter().ok(),
        }
    }
}

pub struct Subscription {
    number: usize,
    /// Closed when dropped.
    _handle: Owned<EVT_HANDLE>,
}

impl Deployment for Deployments {
    type Subscription = Subscription;

    fn subscribe(&self) -> Option<Subscription> {
        let number = SUBSCRIPTIONS.fetch_add(1, SeqCst) + 1;
        // The channel and query are static strings. The callback can be called at any
        // time from now on and never uses `number` as a pointer. A successful call
        // returns a new handle, adopted exactly once.
        let handle = unsafe {
            Owned::new(
                EvtSubscribe(
                    None,
                    None,
                    CHANNEL,
                    w!("*"),
                    None,
                    Some(without_provenance(number)),
                    Some(hint),
                    EvtSubscribeToFutureEvents.0,
                )
                .ok()?,
            )
        };
        let subscription = Subscription {
            number,
            _handle: handle,
        };
        // Looked at last, so that it was enabled with the subscription in place. A
        // disabled channel can be subscribed to, but has no events.
        matches!(enabled(), Ok(true)).then_some(subscription)
    }

    fn failed(&self, subscription: &Subscription) -> bool {
        FAILED.load(SeqCst) >= subscription.number
    }

    fn hints(&self) -> u64 {
        HINTS.load(SeqCst)
    }

    fn list(&self, each: impl FnMut(Listed) -> bool) -> bool {
        visit(each)
    }
}

/// Whether Windows writes events to the channel.
fn enabled() -> Result<bool> {
    let mut value = EVT_VARIANT::default();
    let mut used = 0;
    // The channel is a static string. The new handle is adopted once and open for the
    // second call, which writes at most one value of the given size.
    unsafe {
        let config = Owned::new(EvtOpenChannelConfig(None, CHANNEL, 0)?);
        EvtGetChannelConfigProperty(
            *config,
            EvtChannelConfigEnabled,
            0,
            size_of::<EVT_VARIANT>() as u32,
            Some(&mut value),
            &mut used,
        )?;
    }
    // Any bits are valid for the integer behind it.
    Ok(value.Type == EvtVarTypeBoolean.0 as u32 && unsafe { value.Anonymous.BooleanVal }.as_bool())
}

#[cfg(test)]
pub mod tests {
    use super::{
        super::{System, inventory::Live, wait},
        *,
    };
    use std::sync::Mutex;

    /// Held by each test that uses the statics, so that they do not disturb each other.
    /// It guards nothing else, so a poisoned one is as good.
    pub static STATICS: Mutex<()> = Mutex::new(());

    #[test]
    fn a_callback_only_counts_and_wakes_even_after_its_subscription() {
        let _statics = STATICS.lock();
        let wake = wake().unwrap();
        let stop = event(true).unwrap();
        let call = |action, number| {
            let result = unsafe { hint(action, without_provenance(number), EVT_HANDLE(0)) };
            assert_eq!(result, 0);
            // Each call ends one wait, which resets the event.
            assert!(!wait(&stop, &[wake], None).unwrap());
            assert!(!System.signaled(wake));
        };
        let numbered = |number| Subscription {
            number,
            // Not a handle, so it is not closed.
            _handle: unsafe { Owned::new(EVT_HANDLE(0)) },
        };
        let source = Deployments { _apartment: None };
        // Later than any other subscription, and earlier than those that follow.
        let first = SUBSCRIPTIONS.fetch_add(2, SeqCst) + 1;
        let second = first + 1;
        let (old, new) = (numbered(first), numbered(second));
        let hints = source.hints();
        call(EvtSubscribeActionDeliver, first);
        call(EvtSubscribeActionDeliver, second);
        assert_eq!(source.hints(), hints + 2);
        assert!(!source.failed(&old) && !source.failed(&new));
        // A late error does not reach the subscription that followed.
        call(EvtSubscribeActionError, first);
        assert!(source.failed(&old) && !source.failed(&new));
        call(EvtSubscribeActionError, second);
        call(EvtSubscribeActionError, first);
        assert!(source.failed(&new));
        assert_eq!(source.hints(), hints + 2);
    }
}

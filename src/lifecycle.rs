//! Exactly-once ownership and cleanup of the ETW session and its consumer.
//!
//! The main thread and the console control handler share one `Lifecycle`.
//! Shutdown is requested with an atomic flag before the lock is taken, and
//! the lock serializes acquiring and publishing handles with cleanup, so a
//! handle is either refused after shutdown or published and later cleaned up.
//! The lock is never held while events are processed or output is written.
//! The ETW callback never takes the lock: it only requests shutdown and closes
//! the consumer, leaving the session to the main thread or the handler.

use std::sync::{
    Mutex, MutexGuard, PoisonError,
    atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};
use windows::{
    Win32::Foundation::{
        ERROR_CANCELLED, ERROR_CTX_CLOSE_PENDING, ERROR_INVALID_HANDLE, ERROR_MORE_DATA,
        ERROR_SUCCESS, ERROR_WMI_INSTANCE_NOT_FOUND, WIN32_ERROR,
    },
    core::{Error, HRESULT, Result},
};

/// An invalid consumer handle, as returned by a failed `OpenTraceW`.
pub const INVALID: u64 = u64::MAX;

/// Reported when the session stopped without a shutdown request, such as by
/// `logman stop`. A customer-defined code, so no system error shares it.
pub const EXTERNAL_STOP: HRESULT = HRESULT(0xE000_0001_u32 as i32);

/// The cleanup operations, so tests can substitute fakes.
pub trait Cleanup {
    /// Closes a consumer handle, as `CloseTrace` does.
    fn close(&self, consumer: u64) -> WIN32_ERROR;
    /// Stops a session by its handle, as `ControlTraceW` with
    /// `EVENT_TRACE_CONTROL_STOP` does.
    fn stop(&self, session: u64) -> WIN32_ERROR;
}

pub struct Lifecycle<C> {
    cleanup: C,
    cancelled: AtomicBool,
    /// The published consumer, or `INVALID`. Swapped out to close it once.
    consumer: AtomicU64,
    /// The session this process started and has not stopped or relinquished.
    session: Mutex<Option<u64>>,
    /// The first unexpected cleanup error, or zero.
    error: AtomicU32,
}

impl<C: Cleanup> Lifecycle<C> {
    pub const fn new(cleanup: C) -> Self {
        Self {
            cleanup,
            cancelled: AtomicBool::new(false),
            consumer: AtomicU64::new(INVALID),
            session: Mutex::new(None),
            error: AtomicU32::new(0),
        }
    }

    /// True once shutdown was requested or the session ended.
    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn lock(&self) -> MutexGuard<'_, Option<u64>> {
        // The guarded value is a plain handle, valid even after a panic.
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `start` and publishes the session it returns, unless shutdown was
    /// requested. Returns false if it was.
    pub fn start(&self, start: impl FnOnce() -> Result<u64>) -> Result<bool> {
        let mut session = self.lock();
        if self.cancelled() {
            return Ok(false);
        }
        *session = Some(start()?);
        Ok(true)
    }

    /// Runs `enable` on the published session unless shutdown was requested.
    /// Returns false if it was.
    pub fn enable(&self, enable: impl FnOnce(u64) -> Result<()>) -> Result<bool> {
        let session = self.lock();
        match *session {
            Some(session) if !self.cancelled() => enable(session).map(|()| true),
            _ => Ok(false),
        }
    }

    /// Runs `open` and publishes the consumer it returns, unless shutdown was
    /// requested. Returns `None` if it was.
    pub fn open(&self, open: impl FnOnce() -> Result<u64>) -> Result<Option<u64>> {
        let session = self.lock();
        if session.is_none() || self.cancelled() {
            return Ok(None);
        }
        let consumer = open()?;
        self.consumer.store(consumer, Ordering::SeqCst);
        Ok(Some(consumer))
    }

    /// Requests shutdown without the lock and closes the consumer once,
    /// ending `ProcessTrace`. For the ETW callback and the startup listing.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.close_consumer();
    }

    fn close_consumer(&self) {
        let consumer = self.consumer.swap(INVALID, Ordering::SeqCst);
        if consumer != INVALID {
            let status = self.cleanup.close(consumer);
            // Closing during ProcessTrace completes once it returns.
            if !matches!(status, ERROR_SUCCESS | ERROR_CTX_CLOSE_PENDING) {
                self.record(status);
            }
        }
    }

    fn record(&self, status: WIN32_ERROR) {
        let _ = self
            .error
            .compare_exchange(0, status.0, Ordering::SeqCst, Ordering::SeqCst);
    }

    /// Requests shutdown, then closes the consumer once and stops the session
    /// once. Safe to call from any thread except the ETW callback, any number
    /// of times. Never panics or writes output.
    pub fn shutdown(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        let mut session = self.lock();
        // Close under the lock, so a consumer published just before is closed.
        self.close_consumer();
        if let Some(handle) = session.take() {
            let status = self.cleanup.stop(handle);
            // ERROR_MORE_DATA: stopped, but its final properties did not fit.
            // Not found: stopped externally, so already gone.
            if !matches!(
                status,
                ERROR_SUCCESS | ERROR_MORE_DATA | ERROR_WMI_INSTANCE_NOT_FOUND
            ) {
                self.record(status);
            }
        }
    }

    /// Runs `process`, which must return only when `ProcessTrace` did, unless
    /// shutdown was requested. Then shuts down, so that the session is gone
    /// before the caller waits for anything else. Returns how processing ended;
    /// cleanup errors are left to `result`.
    ///
    /// Only for the thread that opened the consumer, after its startup listing.
    /// Never call this from the ETW callback.
    pub fn finish(&self, process: impl FnOnce() -> WIN32_ERROR) -> Result<()> {
        // A request just after this check closes the consumer, so the failure
        // of `process` then counts as a clean stop.
        let result = if self.cancelled() {
            Ok(())
        } else {
            self.end(process())
        };
        self.shutdown();
        result
    }

    /// Interprets how `ProcessTrace` ended. A successful end without a
    /// shutdown request means the session was stopped externally: it is
    /// relinquished without stopping, since its handle may be reused.
    fn end(&self, status: WIN32_ERROR) -> Result<()> {
        let mut session = self.lock();
        if self.cancelled() {
            // A consumer closed during or just before ProcessTrace.
            if matches!(status, ERROR_CANCELLED | ERROR_INVALID_HANDLE) {
                return Ok(());
            }
        } else if status == ERROR_SUCCESS {
            *session = None;
            self.cancelled.store(true, Ordering::SeqCst);
            return Err(Error::from_hresult(EXTERNAL_STOP));
        }
        status.ok()
    }

    /// The first unexpected cleanup error, if any. Read after `shutdown`.
    pub fn result(&self) -> Result<()> {
        WIN32_ERROR(self.error.load(Ordering::SeqCst)).ok()
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::{
        sync::Barrier,
        thread,
        time::{Duration, Instant},
    };
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS};

    /// Records each handle that is closed or stopped.
    #[derive(Default)]
    pub struct Fake {
        closed: Mutex<Vec<u64>>,
        stopped: Mutex<Vec<u64>>,
        close_status: WIN32_ERROR,
        stop_status: WIN32_ERROR,
    }

    impl Cleanup for Fake {
        fn close(&self, consumer: u64) -> WIN32_ERROR {
            self.closed.lock().unwrap().push(consumer);
            self.close_status
        }
        fn stop(&self, session: u64) -> WIN32_ERROR {
            self.stopped.lock().unwrap().push(session);
            self.stop_status
        }
    }

    pub const SESSION: u64 = 7;
    pub const CONSUMER: u64 = 9;

    pub fn running(fake: Fake) -> Lifecycle<Fake> {
        let lifecycle = Lifecycle::new(fake);
        assert!(lifecycle.start(|| Ok(SESSION)).unwrap());
        assert!(lifecycle.enable(|_| Ok(())).unwrap());
        assert_eq!(lifecycle.open(|| Ok(CONSUMER)).unwrap(), Some(CONSUMER));
        lifecycle
    }

    /// The closed consumers and the stopped sessions.
    pub fn calls(lifecycle: &Lifecycle<Fake>) -> (Vec<u64>, Vec<u64>) {
        let fake = &lifecycle.cleanup;
        (
            fake.closed.lock().unwrap().clone(),
            fake.stopped.lock().unwrap().clone(),
        )
    }

    #[test]
    fn shutdown_before_start_acquires_nothing() {
        let lifecycle = Lifecycle::new(Fake::default());
        lifecycle.shutdown();
        assert!(!lifecycle.start(|| panic!("started")).unwrap());
        assert!(!lifecycle.enable(|_| panic!("enabled")).unwrap());
        assert_eq!(lifecycle.open(|| panic!("opened")).unwrap(), None);
        lifecycle.shutdown();
        assert_eq!(calls(&lifecycle), (vec![], vec![]));
        assert!(lifecycle.result().is_ok());
    }

    #[test]
    fn shutdown_during_setup_stops_the_started_session_once() {
        let lifecycle = Lifecycle::new(Fake::default());
        assert!(lifecycle.start(|| Ok(SESSION)).unwrap());
        lifecycle.shutdown();
        assert!(!lifecycle.enable(|_| panic!("enabled")).unwrap());
        assert_eq!(lifecycle.open(|| panic!("opened")).unwrap(), None);
        lifecycle.shutdown();
        assert_eq!(calls(&lifecycle), (vec![], vec![SESSION]));
    }

    #[test]
    fn handler_waiting_during_start_stops_the_published_session() {
        let lifecycle = Lifecycle::new(Fake::default());
        thread::scope(|scope| {
            let started = lifecycle
                .start(|| {
                    // Ctrl+C arrives while StartTraceW runs under the lock. The
                    // handler must request shutdown before it waits for the lock.
                    scope.spawn(|| lifecycle.shutdown());
                    let deadline = Instant::now() + Duration::from_secs(10);
                    while !lifecycle.cancelled() {
                        assert!(Instant::now() < deadline, "shutdown not requested");
                        thread::yield_now();
                    }
                    Ok(SESSION)
                })
                .unwrap();
            assert!(started);
            assert!(!lifecycle.enable(|_| panic!("enabled")).unwrap());
            assert_eq!(lifecycle.open(|| panic!("opened")).unwrap(), None);
        });
        lifecycle.shutdown();
        assert_eq!(calls(&lifecycle), (vec![], vec![SESSION]));
    }

    #[test]
    fn concurrent_shutdowns_clean_up_exactly_once() {
        const CONTENDERS: usize = 8;
        let lifecycles: Vec<_> = (0..50).map(|_| running(Fake::default())).collect();
        let barrier = Barrier::new(CONTENDERS);
        thread::scope(|scope| {
            for i in 0..CONTENDERS {
                let (lifecycles, barrier) = (&lifecycles, &barrier);
                scope.spawn(move || {
                    for lifecycle in lifecycles {
                        // Release all contenders together on each lifecycle.
                        barrier.wait();
                        // The callback cancels; the handler and main shut down.
                        if i % 3 == 0 {
                            lifecycle.cancel();
                        } else {
                            lifecycle.shutdown();
                        }
                    }
                });
            }
        });
        for lifecycle in &lifecycles {
            lifecycle.shutdown();
            assert_eq!(calls(lifecycle), (vec![CONSUMER], vec![SESSION]));
            assert!(lifecycle.result().is_ok());
        }
    }

    #[test]
    fn callback_cancel_closes_the_consumer_and_leaves_the_session_to_shutdown() {
        let lifecycle = running(Fake::default());
        lifecycle.cancel();
        assert_eq!(calls(&lifecycle), (vec![CONSUMER], vec![]));
        assert!(lifecycle.end(ERROR_SUCCESS).is_ok());
        lifecycle.shutdown();
        assert_eq!(calls(&lifecycle), (vec![CONSUMER], vec![SESSION]));
    }

    #[test]
    fn expected_cleanup_statuses_are_not_errors() {
        for stop_status in [ERROR_SUCCESS, ERROR_MORE_DATA, ERROR_WMI_INSTANCE_NOT_FOUND] {
            let lifecycle = running(Fake {
                close_status: ERROR_CTX_CLOSE_PENDING,
                stop_status,
                ..Fake::default()
            });
            lifecycle.shutdown();
            assert!(lifecycle.result().is_ok());
        }
    }

    #[test]
    fn unexpected_cleanup_errors_are_recorded() {
        let lifecycle = running(Fake {
            stop_status: ERROR_ACCESS_DENIED,
            ..Fake::default()
        });
        lifecycle.shutdown();
        assert_eq!(
            lifecycle.result().unwrap_err().code(),
            ERROR_ACCESS_DENIED.to_hresult()
        );

        let lifecycle = running(Fake {
            close_status: ERROR_INVALID_HANDLE,
            ..Fake::default()
        });
        lifecycle.shutdown();
        assert_eq!(
            lifecycle.result().unwrap_err().code(),
            ERROR_INVALID_HANDLE.to_hresult()
        );
    }

    #[test]
    fn cancelled_ends_are_clean_but_unexpected_errors_are_kept() {
        for status in [ERROR_SUCCESS, ERROR_CANCELLED, ERROR_INVALID_HANDLE] {
            let lifecycle = running(Fake::default());
            lifecycle.shutdown();
            assert!(lifecycle.end(status).is_ok());
        }
        let lifecycle = running(Fake::default());
        lifecycle.shutdown();
        assert_eq!(
            lifecycle.end(ERROR_ACCESS_DENIED).unwrap_err().code(),
            ERROR_ACCESS_DENIED.to_hresult()
        );
    }

    #[test]
    fn finishing_after_a_cancel_skips_processing_and_stops_the_session() {
        let lifecycle = running(Fake::default());
        lifecycle.cancel();
        assert!(lifecycle.finish(|| panic!("processed")).is_ok());
        assert_eq!(calls(&lifecycle), (vec![CONSUMER], vec![SESSION]));
    }

    #[test]
    fn external_stop_relinquishes_the_session_without_stopping_it() {
        let lifecycle = running(Fake::default());
        assert_eq!(
            lifecycle.finish(|| ERROR_SUCCESS).unwrap_err().code(),
            EXTERNAL_STOP
        );
        lifecycle.shutdown();
        assert_eq!(calls(&lifecycle), (vec![CONSUMER], vec![]));
        assert!(lifecycle.result().is_ok());
    }

    #[test]
    fn unexpected_end_stops_the_session_and_outranks_a_cleanup_error() {
        let lifecycle = running(Fake {
            stop_status: ERROR_INVALID_HANDLE,
            ..Fake::default()
        });
        let ended = lifecycle.finish(|| ERROR_ACCESS_DENIED);
        assert_eq!(calls(&lifecycle), (vec![CONSUMER], vec![SESSION]));
        assert_eq!(ended.unwrap_err().code(), ERROR_ACCESS_DENIED.to_hresult());
        // Kept apart, for the caller to report only after a clean end.
        assert_eq!(
            lifecycle.result().unwrap_err().code(),
            ERROR_INVALID_HANDLE.to_hresult()
        );
    }

    #[test]
    fn name_collision_fails_without_stopping_anything() {
        // Another live instance or a leftover session owns the name.
        let lifecycle = Lifecycle::new(Fake::default());
        let error = lifecycle
            .start(|| Err(ERROR_ALREADY_EXISTS.into()))
            .unwrap_err();
        assert_eq!(error.code(), ERROR_ALREADY_EXISTS.to_hresult());
        lifecycle.shutdown();
        assert_eq!(calls(&lifecycle), (vec![], vec![]));
    }

    #[test]
    fn failed_setup_stops_the_started_session() {
        let lifecycle = Lifecycle::new(Fake::default());
        assert!(lifecycle.start(|| Ok(SESSION)).unwrap());
        assert!(
            lifecycle
                .enable(|_| Err(ERROR_ACCESS_DENIED.into()))
                .is_err()
        );
        lifecycle.shutdown();
        assert_eq!(calls(&lifecycle), (vec![], vec![SESSION]));
    }
}

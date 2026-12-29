//! Remembering, across the monitor's runs, that a run may have left a gap: one flag in
//! a protected registry key, set before monitoring starts and cleared only once a
//! writer's database has taken over telling.
//!
//! Test-only like its parent, and nothing calls it outside tests. Without this, a
//! monitor that ends before a writer began leaves a database that looks complete. A set
//! flag only says that an earlier run did not get to clear it. That run may have missed
//! nothing, and which observations are missing, if any, is not known.
//!
//! Only a monitor that holds the `MonitorLock` can use the flag. Otherwise one that is
//! still finishing could clear it after the next one had set it. A monitor that was
//! refused the lock must leave the flag alone and use `StartupMark::refused`.
//!
//! The flag is the value `Armed`, a `REG_DWORD` of 0 or 1. It must exist already.
//! Nothing here creates, repairs or removes it, or changes any other value of the key.
//! It decides nothing but that warning: it is no permission to use, retry, recover,
//! reset or delete anything. It is not flushed, so nothing is promised after a power
//! loss or a crash of Windows.

use crate::owner_lock::MonitorLock;
use windows::{
    Win32::{
        Foundation::ERROR_SUCCESS,
        System::Registry::{HKEY, REG_DWORD, REG_VALUE_TYPE, RegQueryValueExW, RegSetValueExW},
    },
    core::{Owned, PCWSTR, w},
};

/// The key's only value that is used.
const VALUE: PCWSTR = w!("Armed");

/// The flag of one trusted history, for one run of the monitor. As long as this may
/// still be used, the `MonitorLock` it was armed with cannot be released by dropping
/// it, nor used for another mark. A `refused` mark has no lock and no flag.
///
/// Dropping this changes nothing: a flag that was set stays set for the next run.
#[must_use = "the run must use its known gap, and warn if it is not armed"]
pub struct StartupMark<'k> {
    /// The key whose flag this run set. `None` if it could not.
    key: Option<&'k mut Owned<HKEY>>,
    known_gap: bool,
}

impl<'k> StartupMark<'k> {
    /// Reads the flag in `key` once and then sets it, also if it was set already. A
    /// missing, unreadable or unexpected flag is left as it is. Pass `None` if there is
    /// no key to use. Without a lock, this cannot be called: use `refused` then.
    ///
    /// Call this once per run, before monitoring starts, and not again for another
    /// writer. If the result is not `armed`, the caller must warn about that by its own
    /// means and still monitor: nothing may then tell the next run.
    ///
    /// The caller must be the trusted, elevated monitor. `key` must be open for reading
    /// and setting values, in the 64-bit view of the local machine's registry, not
    /// volatile, and meant for this history's flag alone, so not the key of its record.
    /// The caller must have checked which key it is, its owner and rules, that only
    /// SYSTEM and Administrators may open it, that it is no link and not virtualized,
    /// and that it belongs to this history. The installer must have written the 0, once,
    /// for a history that it knew to be new.
    ///
    /// `_lock` must be the lock for this same history, taken before this run touched the
    /// flag or started monitoring. It is borrowed until after the last possible
    /// `clear_after_begin`, but the caller must keep it for the whole run, also once this
    /// mark is gone. It keeps out only monitors that take it too. Nobody else may use the
    /// flag meanwhile through any handle or process, and neither the key nor the history
    /// may be reset or replaced. None of all that is checked.
    ///
    /// The calls to Windows can block, here and in `clear_after_begin`, so neither
    /// belongs where events are handled or under a lock of the streams.
    pub fn arm(_lock: &'k mut MonitorLock<'_>, key: Option<&'k mut Owned<HKEY>>) -> Self {
        Self::arm_in_order(key, read, set)
    }

    /// The mark of a run that was refused the `MonitorLock`, either way: not `armed`,
    /// with a known gap and nothing to clear. Such a run must not read or change the
    /// flag, or try again to take the lock or to `arm`.
    ///
    /// A refusal neither permits nor forbids monitoring. If the caller knows
    /// independently that it may monitor, with its own checks for maintenance and for a
    /// retired or replaced history, it should try to start the usual trace once, without
    /// waiting for the lock. If that fails, as when another monitor has the trace, it
    /// must not say that it is monitoring. Once it listens, it must warn for the whole
    /// run that "Some saves may be missing", apart from any warning that saving fails
    /// now. Every writer start, each permitted independently too, gets the known gap.
    ///
    /// The next run may still miss the warning: the lock's holder may clear the flag, and
    /// this run may end before a writer's database has recorded the gap.
    pub fn refused() -> Self {
        Self {
            key: None,
            known_gap: true,
        }
    }

    /// Does what `arm` does with the given steps, but does not ask for the lock, so only
    /// `arm` and tests may call it. Nothing is set unless `read` gives what the flag was.
    fn arm_in_order(
        key: Option<&'k mut Owned<HKEY>>,
        read: impl FnOnce(&Owned<HKEY>) -> Option<bool>,
        set: impl FnOnce(&Owned<HKEY>, bool) -> bool,
    ) -> Self {
        let armed = key.and_then(|key| {
            let before = read(key)?;
            set(key, true).then_some((key, before))
        });
        match armed {
            Some((key, before)) => Self {
                key: Some(key),
                known_gap: before,
            },
            None => Self::refused(),
        }
    }

    /// Whether the flag was read and is now set for this run.
    pub fn armed(&self) -> bool {
        self.key.is_some()
    }

    /// Whether an earlier run may have left a gap. Always true if this is not `armed`.
    /// False only means that the flag was 0, not that the history is complete.
    ///
    /// The caller must keep this for the rest of the run, as `clear_after_begin` uses
    /// the mark up. Each `start_arguments` for this history needs it, together with
    /// whatever else the monitor suspects by then.
    pub fn known_gap(&self) -> bool {
        self.known_gap
    }

    /// Tries once to set the flag back to 0, and returns whether that worked. If not,
    /// the caller must warn and not try again: the next run may then report a gap that
    /// the database already tells of, or one that never was, even after a clean finish.
    /// Without an `armed` mark, nothing is written and this is false.
    ///
    /// Save `known_gap` for the rest of the run before calling this.
    ///
    /// The caller must have proof that a writer began an attempt for this very history
    /// with the known gap that `start_arguments` required, over streams that `connect`
    /// gave for it. Only one of these is proof:
    ///
    /// - A `HANDLED` that answers a row still outstanding in that attempt, which has not
    ///   ended. It does not show that the row was saved. If anything is lost that the
    ///   attempt was not told of, before or after this call, the monitor must never send
    ///   `End` in it. It then stays pending, which tells the next run.
    /// - A valid `FINISHED` for that attempt, whose `End` was sent with no such loss.
    ///
    /// With either proof, monitoring must stop before `End` is sent in that attempt, and
    /// may resume only in a new run, after its own `arm`. Otherwise a later loss could be
    /// silent, as the flag is 0 and the attempt has finished.
    ///
    /// A service that runs, a connection, a timeout, the writer's exit, or a reply that
    /// is late, unexpected or from another attempt is no proof. Without proof, drop this
    /// instead. None of that is checked.
    #[must_use = "if this failed, the caller must warn"]
    pub fn clear_after_begin(self) -> bool {
        self.clear_with(set)
    }

    /// Does what `clear_after_begin` does, with `set` to write the flag.
    fn clear_with(self, set: impl FnOnce(&Owned<HKEY>, bool) -> bool) -> bool {
        self.key.is_some_and(|key| set(key, false))
    }
}

/// Reads the flag. `None` if it is missing, unreadable or not exactly as `set` writes it.
fn read(key: &Owned<HKEY>) -> Option<bool> {
    let mut data = [0; size_of::<u32>()];
    let mut bytes = data.len() as u32;
    let mut kind = REG_VALUE_TYPE::default();
    // SAFETY: the name ends in a NUL, `data` is a live local of `bytes` bytes, as are
    // the other outputs, and the key is borrowed open.
    let status = unsafe {
        RegQueryValueExW(
            **key,
            VALUE,
            None,
            Some(&mut kind),
            Some(data.as_mut_ptr()),
            Some(&mut bytes),
        )
    };
    // A longer value also fails.
    if status != ERROR_SUCCESS {
        return None;
    }
    decode(kind, data.get(..bytes as usize)?)
}

/// The flag in a value of type `kind`, if it has the one accepted form.
fn decode(kind: REG_VALUE_TYPE, data: &[u8]) -> Option<bool> {
    match data {
        _ if kind != REG_DWORD => None,
        [0, 0, 0, 0] => Some(false),
        [1, 0, 0, 0] => Some(true),
        _ => None,
    }
}

/// Writes the flag and returns whether Windows accepted it.
fn set(key: &Owned<HKEY>, armed: bool) -> bool {
    let data = u32::from(armed).to_le_bytes();
    // SAFETY: the name ends in a NUL, and it and the data outlive the call. The key is
    // borrowed open.
    let status = unsafe { RegSetValueExW(**key, VALUE, None, REG_DWORD, Some(&data)) };
    status == ERROR_SUCCESS
}

/// No test opens a key. The steps are replaced, or Windows refuses the null handle.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::writer_directory::StartupMark;
    use std::cell::{Cell, RefCell};
    use windows::Win32::System::Registry::{REG_BINARY, REG_DWORD_BIG_ENDIAN};

    /// A handle that Windows refuses and that needs no closing.
    fn no_key() -> Owned<HKEY> {
        // SAFETY: a null handle owns nothing, and dropping it does nothing.
        unsafe { Owned::new(HKEY::default()) }
    }

    /// A flag, what was done to it, and whether it can be written.
    struct Flag {
        value: Cell<Option<bool>>,
        steps: RefCell<Vec<&'static str>>,
        writable: Cell<bool>,
    }

    impl Flag {
        fn new(value: Option<bool>, writable: bool) -> Self {
            Self {
                value: Cell::new(value),
                steps: RefCell::default(),
                writable: Cell::new(writable),
            }
        }

        fn set(&self, armed: bool) -> bool {
            self.steps
                .borrow_mut()
                .push(if armed { "arm" } else { "clear" });
            if self.writable.get() {
                self.value.set(Some(armed));
            }
            self.writable.get()
        }

        fn arm<'k>(&self, key: &'k mut Owned<HKEY>) -> StartupMark<'k> {
            let read = |_: &Owned<HKEY>| {
                self.steps.borrow_mut().push("read");
                self.value.get()
            };
            StartupMark::arm_in_order(Some(key), read, |_, armed| self.set(armed))
        }

        fn clear(&self, mark: StartupMark<'_>) -> bool {
            mark.clear_with(|_, armed| self.set(armed))
        }
    }

    #[test]
    fn a_run_learns_what_the_flag_was_and_leaves_it_set_unless_cleared() {
        let mut key = no_key();
        let flag = Flag::new(Some(false), true);
        // The first run is abandoned, so the second learns of it and clears the flag.
        for (known_gap, clears) in [(false, false), (true, true), (false, false)] {
            flag.steps.take();
            let mark = flag.arm(&mut key);
            assert_eq!((mark.armed(), mark.known_gap()), (true, known_gap));
            assert_eq!(flag.steps.take(), ["read", "arm"]);
            assert_eq!(flag.value.get(), Some(true));
            if clears {
                assert!(flag.clear(mark));
                assert_eq!(flag.steps.take(), ["clear"]);
            } else {
                drop(mark);
                assert!(flag.steps.take().is_empty());
            }
            assert_eq!(flag.value.get(), Some(!clears));
        }
    }

    #[test]
    fn a_flag_that_cannot_be_read_or_set_is_a_known_gap_and_is_never_cleared() {
        let mut key = no_key();
        for (value, writable, steps) in [
            (None, true, &["read"][..]),
            (Some(false), false, &["read", "arm"]),
            (Some(true), false, &["read", "arm"]),
        ] {
            let flag = Flag::new(value, writable);
            let mark = flag.arm(&mut key);
            assert_eq!((mark.armed(), mark.known_gap()), (false, true));
            // Not even if it could be written by now.
            flag.writable.set(true);
            assert!(!flag.clear(mark));
            assert_eq!(flag.steps.take(), steps);
            assert_eq!(flag.value.get(), value);
        }
    }

    #[test]
    fn a_failed_clear_is_reported_after_one_try_and_leaves_the_flag_set() {
        let mut key = no_key();
        let flag = Flag::new(Some(false), true);
        let mark = flag.arm(&mut key);
        flag.writable.set(false);
        assert!(!flag.clear(mark));
        assert_eq!(flag.steps.take(), ["read", "arm", "clear"]);
        assert_eq!(flag.value.get(), Some(true));
    }

    #[test]
    fn without_a_usable_key_a_gap_is_known_and_nothing_can_be_cleared() {
        let mut key = no_key();
        assert!(read(&key).is_none() && !set(&key, true));
        for key in [None, Some(&mut key)] {
            // As `arm` does, which needs a lock that only an administrator could set up.
            let mark = StartupMark::arm_in_order(key, read, set);
            assert_eq!((mark.armed(), mark.known_gap()), (false, true));
            assert!(!mark.clear_after_begin());
        }
    }

    #[test]
    fn a_refused_run_knows_of_a_gap_and_never_writes_the_flag() {
        let flag = Flag::new(Some(true), true);
        let mark = StartupMark::refused();
        assert_eq!((mark.armed(), mark.known_gap()), (false, true));
        assert!(!flag.clear(mark));
        assert!(flag.steps.take().is_empty());
    }

    #[test]
    fn only_a_dword_of_zero_or_one_is_a_flag() {
        assert_eq!(decode(REG_DWORD, &[0, 0, 0, 0]), Some(false));
        assert_eq!(decode(REG_DWORD, &[1, 0, 0, 0]), Some(true));
        for (kind, data) in [
            (REG_DWORD, &[][..]),
            (REG_DWORD, &[1, 0, 0]),
            (REG_DWORD, &[1, 0, 0, 0, 0]),
            (REG_DWORD, &[2, 0, 0, 0]),
            (REG_DWORD, &[0, 0, 0, 1]),
            (REG_DWORD_BIG_ENDIAN, &[0, 0, 0, 0]),
            (REG_BINARY, &[0, 0, 0, 0]),
        ] {
            assert_eq!(decode(kind, data), None, "{kind:?} {data:?}");
        }
    }
}

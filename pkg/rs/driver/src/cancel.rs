//! The shared cancellation cell: the session's abort sources trip it
//! beside their boundary flags, and an armed driver wait loop reads it
//! once per poll slice. A one-shot run never arms it.

use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

/// Why the cell tripped, when it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CancelState {
    /// Not tripped.
    None,
    /// The session's client cancelled the running command.
    Cancel,
    /// The session's wall-clock budget ran out.
    Deadline,
}

impl CancelState {
    fn of(raw: u8) -> Self {
        match raw {
            1 => Self::Cancel,
            2 => Self::Deadline,
            _ => Self::None,
        }
    }

    fn raw(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Cancel => 1,
            Self::Deadline => 2,
        }
    }
}

/// The token every abort source and the armed driver share.
#[derive(Clone, Debug)]
pub struct Cancel(Arc<AtomicU8>);

impl Cancel {
    /// A fresh, untripped token.
    pub fn new() -> Self {
        Self(Arc::new(AtomicU8::new(0)))
    }

    /// Trip the token; the spelling says which abort source fired. The
    /// first trip stands: later sources share the flags that spell
    /// their own failure.
    pub fn trip(&self, state: CancelState) {
        let _ = self.0.compare_exchange(
            CancelState::None.raw(),
            state.raw(),
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    /// Clear the token before a command runs, so a stale trip cannot
    /// poison the next command's waits.
    pub fn reset(&self) {
        self.0.store(CancelState::None.raw(), Ordering::SeqCst);
    }

    /// Why the token tripped, or [`CancelState::None`].
    pub fn state(&self) -> CancelState {
        CancelState::of(self.0.load(Ordering::SeqCst))
    }

    /// Whether a wait loop must return at once.
    pub fn tripped(&self) -> bool {
        self.state() != CancelState::None
    }
}

impl Default for Cancel {
    fn default() -> Self {
        Self::new()
    }
}

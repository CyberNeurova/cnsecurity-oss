//! The user changed a file by hand, in the Files panel's editor.
//!
//! The engine refuses an exact repeat of a call that has returned the same thing twice
//! (`call_repeats`), including across a chat's turns, and that refusal says running it
//! again "cannot produce anything new". After a save it can. A run's own edits already
//! clear those records; this is how the user's do. One counter for the whole process,
//! since any chat might have read the file: a spurious clear only costs a re-read.

use std::sync::atomic::{AtomicU64, Ordering};

static EDITS: AtomicU64 = AtomicU64::new(0);

/// A file was saved by hand.
pub fn note() {
    EDITS.fetch_add(1, Ordering::SeqCst);
}

/// How many hand saves so far. Only ever compared with an earlier value.
pub fn generation() -> u64 {
    EDITS.load(Ordering::SeqCst)
}

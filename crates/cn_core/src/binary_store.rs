//! Binary-analysis Phase 1 — process-singleton store of recent
//! [`BinaryReport`]s. The `BinaryInfo` tool pushes here after a successful
//! parse (it runs in async tool-exec, so a process-global `OnceLock` static —
//! the same pattern as [`crate::tasklist`]).
//! The dock's Binary panel reads on every render.
//!
//! Scope: a small most-recent-first history (capped) so a researcher who
//! triages several libs sees them all; re-analyzing the same file (matched
//! by sha256) moves it to the front instead of duplicating.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

pub use crate::tools::BinaryReport;
pub use crate::tools::FunctionEntry;

/// How many recent reports to retain.
const MAX_REPORTS: usize = 12;
/// How many recent function tables to retain (one per analyzed binary).
const MAX_FUNCTION_TABLES: usize = 6;

static STORE: OnceLock<BinaryAnalysisStore> = OnceLock::new();

/// Phase-3 — a ranked function table for one binary, captured from a
/// successful `FunctionTable` tool run so the dock can show "which
/// functions matter" (most-called, biggest, most-complex) without the
/// user re-reading the chat. Keyed by file path.
#[derive(Clone)]
pub struct FunctionTableSnapshot {
    pub path: String,
    /// Total functions rizin found (the table itself is the top-N slice).
    pub total: usize,
    /// Which metric the rows are ranked by ("instrs", "callers", …).
    pub sorted_by: String,
    pub functions: Vec<FunctionEntry>,
}

/// How many recent decompiled functions to retain (for the dock's code viewer).
const MAX_DECOMPILED: usize = 24;

/// A decompiled function captured from `DecompileFunction` / `GhidraDecompile`
/// so the dock's Binary panel can show the actual code (not just metadata).
#[derive(Clone)]
pub struct DecompiledFunction {
    /// Source binary path.
    pub path: String,
    /// Function name or address.
    pub name: String,
    /// Decompiled C / pseudocode.
    pub code: String,
    /// Backend that produced it ("ghidra" | "rizin").
    pub backend: String,
}

pub struct BinaryAnalysisStore {
    reports: Mutex<Vec<BinaryReport>>,
    function_tables: Mutex<Vec<FunctionTableSnapshot>>,
    decompiled: Mutex<Vec<DecompiledFunction>>,
    /// Index into `decompiled` of the function shown in the viewer's code pane.
    selected: AtomicUsize,
}

impl BinaryAnalysisStore {
    pub fn get() -> &'static BinaryAnalysisStore {
        STORE.get_or_init(|| BinaryAnalysisStore {
            reports: Mutex::new(Vec::new()),
            function_tables: Mutex::new(Vec::new()),
            decompiled: Mutex::new(Vec::new()),
            selected: AtomicUsize::new(0),
        })
    }

    /// Which decompiled function the viewer shows (index into `decompiled()`).
    pub fn selected_decompiled(&self) -> usize {
        self.selected.load(Ordering::Relaxed)
    }

    /// Pick which decompiled function the viewer shows (from a function-list click).
    pub fn set_selected_decompiled(&self, i: usize) {
        self.selected.store(i, Ordering::Relaxed);
    }

    /// Record a fresh report at the front; de-dupe by sha256 so re-running
    /// `BinaryInfo` on the same file refreshes rather than duplicates.
    pub fn push(&self, report: BinaryReport) {
        if let Ok(mut g) = self.reports.lock() {
            g.retain(|r| r.sha256 != report.sha256);
            g.insert(0, report);
            g.truncate(MAX_REPORTS);
        }
    }

    pub fn snapshot(&self) -> Vec<BinaryReport> {
        self.reports.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Record a fresh function table at the front; de-dupe by path so
    /// re-ranking the same binary refreshes rather than duplicates.
    pub fn push_function_table(&self, table: FunctionTableSnapshot) {
        if let Ok(mut g) = self.function_tables.lock() {
            g.retain(|t| t.path != table.path);
            g.insert(0, table);
            g.truncate(MAX_FUNCTION_TABLES);
        }
    }

    pub fn function_tables(&self) -> Vec<FunctionTableSnapshot> {
        self.function_tables
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Record a decompiled function at the front; de-dupe by (path, name) so
    /// re-decompiling the same function refreshes rather than duplicates.
    pub fn push_decompiled(&self, func: DecompiledFunction) {
        if let Ok(mut g) = self.decompiled.lock() {
            g.retain(|d| !(d.path == func.path && d.name == func.name));
            g.insert(0, func);
            g.truncate(MAX_DECOMPILED);
        }
        // Show the just-decompiled function (now at the front).
        self.selected.store(0, Ordering::Relaxed);
    }

    pub fn decompiled(&self) -> Vec<DecompiledFunction> {
        self.decompiled.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.reports.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.function_tables.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.decompiled.lock() {
            g.clear();
        }
    }

    pub fn is_empty(&self) -> bool {
        let no_reports = self.reports.lock().map(|g| g.is_empty()).unwrap_or(true);
        let no_tables = self
            .function_tables
            .lock()
            .map(|g| g.is_empty())
            .unwrap_or(true);
        let no_decomp = self.decompiled.lock().map(|g| g.is_empty()).unwrap_or(true);
        no_reports && no_tables && no_decomp
    }
}

//! Slice 68t (Stage 2b) — process-singleton store for the model's
//! declared task list. The TaskList tool writes here from async tool
//! exec; the Research preview pane reads on every render. State
//! lives in a `Mutex<Vec<TaskItem>>` behind a `OnceLock` so both
//! sides see the same data.
//!
//! Scope: single active TaskList per process. A second `set` action
//! replaces the first. That matches "the model just declared a new
//! plan" — we don't try to merge or keep history.

use std::sync::{Mutex, OnceLock};

pub use crate::tools::{TaskItem, TaskStatus};

static STORE: OnceLock<TaskListStore> = OnceLock::new();

pub struct TaskListStore {
    items: Mutex<Vec<TaskItem>>,
}

impl TaskListStore {
    /// A fresh, standalone store. Used for **per-run isolation**: each spawned
    /// sub-agent gets its own so a parallel fan-out doesn't share the process
    /// global that backs the main agent's UI task tracker (otherwise N
    /// sub-agents each calling `TaskList set` overwrite one another and pollute
    /// what the desktop's `get_tasks` shows). The MAIN run keeps using
    /// [`get`](TaskListStore::get) so the UI contract is unchanged.
    pub fn new() -> TaskListStore {
        TaskListStore {
            items: Mutex::new(Vec::new()),
        }
    }

    pub fn get() -> &'static TaskListStore {
        STORE.get_or_init(|| TaskListStore {
            items: Mutex::new(Vec::new()),
        })
    }

    pub fn set_tasks(&self, items: Vec<TaskItem>) {
        if let Ok(mut g) = self.items.lock() {
            *g = items;
        }
    }

    pub fn snapshot(&self) -> Vec<TaskItem> {
        self.items
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn update(
        &self,
        index: usize,
        new_status: TaskStatus,
        fail_reason: Option<String>,
    ) -> Result<TaskItem, String> {
        let mut g = self
            .items
            .lock()
            .map_err(|_| "task list lock poisoned".to_string())?;
        let len = g.len();
        let item = g
            .get_mut(index)
            .ok_or_else(|| format!("task index {index} out of range (len = {len})"))?;
        item.status = new_status;
        item.fail_reason = if matches!(new_status, TaskStatus::Failed | TaskStatus::Blocked) {
            fail_reason
        } else {
            None
        };
        item.blocked_on = None;
        Ok(item.clone())
    }

    /// Mark a task blocked: what stops it, and who can clear it (`self` |
    /// `agent` | `user`).
    pub fn block(&self, index: usize, reason: String, who: &str) -> Result<TaskItem, String> {
        self.update(index, TaskStatus::Blocked, Some(reason))?;
        let mut g = self.items.lock().map_err(|_| "task list lock poisoned".to_string())?;
        let item = g.get_mut(index).ok_or_else(|| format!("task index {index} out of range"))?;
        item.blocked_on = Some(who.to_string());
        Ok(item.clone())
    }

    /// Blocked tasks only the user can clear: (label, what's needed).
    pub fn waiting_on_user(&self) -> Vec<(String, String)> {
        self.snapshot()
            .into_iter()
            .filter(|t| t.status == TaskStatus::Blocked && t.blocked_on.as_deref() == Some("user"))
            .map(|t| (t.label, t.fail_reason.unwrap_or_default()))
            .collect()
    }

    /// Reconcile the list when a run STOPS: any task left `InProgress` is
    /// reverted to `Pending`. "In progress" is a LIVE state — it means the agent
    /// is working the item right now. The moment `run_headless` returns (clean
    /// finish, error, cancel, or the iteration backstop), nothing is working it
    /// anymore, so a lingering `InProgress` is a lie the UI renders as a
    /// perpetual "Running" chip (the reported "task shows running but it's
    /// stuck"). Reverting to `Pending` makes the tracker truthful — the item is
    /// simply not-yet-done — and a later "continue" re-marks it started. Leaves
    /// `Completed`/`Failed` untouched (those are real outcomes). Returns the
    /// number of items changed so the caller can decide whether to re-emit.
    pub fn reset_running_to_pending(&self) -> usize {
        let mut changed = 0;
        if let Ok(mut g) = self.items.lock() {
            for item in g.iter_mut() {
                if matches!(item.status, TaskStatus::InProgress) {
                    item.status = TaskStatus::Pending;
                    changed += 1;
                }
            }
        }
        changed
    }

    /// Slice 68t — wipe the list. Called when a fresh chat starts so
    /// the previous chat's TaskList doesn't leak into the new one's
    /// preview pane.
    pub fn clear(&self) {
        if let Ok(mut g) = self.items.lock() {
            g.clear();
        }
    }

    pub fn is_empty(&self) -> bool {
        self.items.lock().map(|g| g.is_empty()).unwrap_or(true)
    }
}

impl Default for TaskListStore {
    fn default() -> Self {
        Self::new()
    }
}

//! One writer at a time per file.
//!
//! Sub-agents run in parallel in one process. Two of them editing the same file
//! each read it, changed their part and wrote it back, so whichever wrote last
//! silently dropped the other's edit (the "concurrent file access between
//! sub-agents is where the harness is weakest" finding in the owner's ponytail
//! run). FileWrite and FileEdit now hold this file's lock from their read to
//! their write, so concurrent edits to one file apply one after the other.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

fn locks() -> &'static Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>> {
    static L: OnceLock<Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    L.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The same key for every spelling of one file (case on Windows, `./`, `..`).
fn key(path: &Path) -> PathBuf {
    let p = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if cfg!(windows) {
        PathBuf::from(p.to_string_lossy().to_lowercase())
    } else {
        p
    }
}

/// Wait for, then hold, `path`'s lock until the guard drops.
pub(crate) async fn lock(path: &Path) -> tokio::sync::OwnedMutexGuard<()> {
    let m = {
        let mut g = locks().lock().unwrap_or_else(|p| p.into_inner());
        // Drop locks nobody holds or waits on, so the map stays small.
        if g.len() > 256 {
            g.retain(|_, m| Arc::strong_count(m) > 1);
        }
        g.entry(key(path)).or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))).clone()
    };
    m.lock_owned().await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two edits of one file at once both land: the second waits for the first.
    #[tokio::test]
    async fn concurrent_edits_to_one_file_both_land() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("shared.md");
        std::fs::write(&p, "start\n").unwrap();
        let mut tasks = Vec::new();
        for i in 0..8 {
            let p = p.clone();
            tasks.push(tokio::spawn(async move {
                let _g = lock(&p).await;
                let before = tokio::fs::read_to_string(&p).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                tokio::fs::write(&p, format!("{before}line {i}\n")).await.unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let out = std::fs::read_to_string(&p).unwrap();
        for i in 0..8 {
            assert!(out.contains(&format!("line {i}\n")), "edit {i} was lost:\n{out}");
        }
    }
}

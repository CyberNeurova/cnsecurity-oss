//! What the elements in the user's real browser were called when last read.
//!
//! A click by `ref` carries no words of its own, so the gate had nothing to judge
//! and "Delete account" went through like any other click. `browser_read` returns
//! each element's `ref`, role and name; they're kept here per tab so the gate can
//! look a ref up. A ref that was never read has no label, and that asks.
//!
//! Process-wide because the tabs are: refs are the extension's, not a run's.

use std::collections::HashMap;
use std::sync::Mutex;

use serde_json::Value;

const MAX_TABS: usize = 16;
const MAX_PER_TAB: usize = 5000;

/// Most recently read last.
static SNAPSHOTS: Mutex<Vec<(Option<i64>, HashMap<String, String>)>> = Mutex::new(Vec::new());

fn node_key(id: i64) -> String {
    format!("#{id}")
}

/// Every element in a result, wherever it nests. A connector's result may hold the
/// snapshot as JSON text.
fn collect(v: &Value, into: &mut HashMap<String, String>, depth: usize) {
    if depth > 12 || into.len() >= MAX_PER_TAB {
        return;
    }
    match v {
        Value::Object(o) => {
            let label = ["name", "ariaLabel", "text"]
                .iter()
                .find_map(|k| o.get(*k).and_then(|s| s.as_str()).filter(|s| !s.trim().is_empty()))
                .unwrap_or_default();
            if let Some(r) = o.get("ref").and_then(|r| r.as_str()) {
                into.insert(r.to_string(), label.to_string());
            }
            if let Some(n) = o.get("nodeId").and_then(|n| n.as_i64()) {
                into.insert(node_key(n), label.to_string());
            }
            o.values().for_each(|c| collect(c, into, depth + 1));
        }
        Value::Array(a) => a.iter().for_each(|c| collect(c, into, depth + 1)),
        Value::String(s) if s.starts_with(['{', '[']) => {
            if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                collect(&parsed, into, depth + 1);
            }
        }
        _ => {}
    }
}

/// Keep the labels from a `browser_read` (or a batch that read). A read from the
/// top replaces what was known of that tab; a later page of the same read adds to it.
pub(super) fn remember(args: &Value, data: &Value) {
    let mut found = HashMap::new();
    collect(data, &mut found, 0);
    if found.is_empty() {
        return;
    }
    let tab = args.get("tabId").or_else(|| data.get("tabId")).and_then(|v| v.as_i64());
    let continues = args.get("offset").and_then(|v| v.as_i64()).is_some_and(|o| o > 0);
    let mut all = SNAPSHOTS.lock().unwrap_or_else(|p| p.into_inner());
    let old = all.iter().position(|(t, _)| *t == tab).map(|i| all.remove(i));
    let merged = match old {
        Some((_, mut known)) if continues && known.len() + found.len() <= MAX_PER_TAB => {
            known.extend(found);
            known
        }
        _ => found,
    };
    all.push((tab, merged));
    if all.len() > MAX_TABS {
        all.remove(0);
    }
}

/// The label of the element a click names, if a read has seen it and it has one.
pub(super) fn label_for(args: &Value) -> Option<String> {
    let key = args
        .get("ref")
        .and_then(|r| r.as_str())
        .map(str::to_string)
        .or_else(|| args.get("nodeId").and_then(|n| n.as_i64()).map(node_key))?;
    let tab = args.get("tabId").and_then(|v| v.as_i64());
    let all = SNAPSHOTS.lock().unwrap_or_else(|p| p.into_inner());
    all.iter()
        .rev()
        .filter(|(t, _)| tab.is_none() || *t == tab || t.is_none())
        .find_map(|(_, m)| m.get(&key))
        .filter(|l| !l.trim().is_empty())
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_read_replaces_a_tab_and_a_next_page_adds_to_it() {
        let snap = |r: &str, n: &str| serde_json::json!({ "nodes": [{ "ref": r, "name": n }] });
        let args = serde_json::json!({ "tabId": 777001 });
        remember(&args, &snap("e777001", "One"));
        assert_eq!(label_for(&serde_json::json!({ "ref": "e777001", "tabId": 777001 })).as_deref(), Some("One"));
        remember(&serde_json::json!({ "tabId": 777001, "offset": 200 }), &snap("e777002", "Two"));
        assert_eq!(label_for(&serde_json::json!({ "ref": "e777001", "tabId": 777001 })).as_deref(), Some("One"));
        assert_eq!(label_for(&serde_json::json!({ "ref": "e777002", "tabId": 777001 })).as_deref(), Some("Two"));
        remember(&args, &snap("e777003", "Three"));
        assert_eq!(label_for(&serde_json::json!({ "ref": "e777001", "tabId": 777001 })), None, "gone with the old page");
        assert_eq!(label_for(&serde_json::json!({ "ref": "e777003", "tabId": 777002 })), None, "another tab's ref");
    }

    #[test]
    fn a_snapshot_inside_text_is_read_too() {
        let text = serde_json::json!({ "ref": "e777010", "name": "Pay" }).to_string();
        remember(&serde_json::json!({ "tabId": 777010 }), &serde_json::json!({ "content": [{ "text": format!("[{text}]") }] }));
        assert_eq!(label_for(&serde_json::json!({ "ref": "e777010" })).as_deref(), Some("Pay"));
    }
}

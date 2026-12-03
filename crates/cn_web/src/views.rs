//! Saved views: what the agent drew with the view tools (`Diagram`, `Table`),
//! kept per project under the app's folder so a map can grow over a run and
//! outlive it. A call in `replace` mode overwrites its view; `merge` (diagram)
//! and `append` (table) add to it.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::Serialize;
use serde_json::{json, Value};

use crate::projects;

/// Sub-agents can draw into the same view at once; one lock keeps each update whole.
static WRITE: Mutex<()> = Mutex::new(());

const MAX_NODES: usize = 2_000;
const MAX_EDGES: usize = 6_000;
const MAX_GROUPS: usize = 200;
const MAX_ROWS: usize = 10_000;

fn dir_of(project: &Path) -> PathBuf {
    projects::meta(project).join("views")
}

/// Ids come from the engine already cleaned; check again before using one as a file name.
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn path_of(project: &Path, id: &str) -> Option<PathBuf> {
    valid_id(id).then(|| dir_of(project).join(format!("{id}.json")))
}

fn arr(v: &Value, key: &str) -> Vec<Value> {
    v.get(key).and_then(Value::as_array).cloned().unwrap_or_default()
}

fn key_of(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or_default().to_string()
}

/// Items of `old` then `new`, a later item replacing an earlier one with the same key.
fn upsert(old: Vec<Value>, new: Vec<Value>, key: impl Fn(&Value) -> String) -> Vec<Value> {
    let mut out = old;
    for item in new {
        let k = key(&item);
        match out.iter_mut().find(|o| key(o) == k) {
            Some(slot) => {
                if let (Some(slot), Some(item)) = (slot.as_object_mut(), item.as_object()) {
                    for (field, value) in item {
                        slot.insert(field.clone(), value.clone());
                    }
                }
            }
            None => out.push(item),
        }
    }
    out
}

/// `incoming` added to `existing` per its mode. Over the caps, the add is refused
/// and the saved view kept, so a runaway loop can't grow a file without bound.
fn combine(existing: Option<Value>, incoming: &Value) -> Result<Value, String> {
    let mode = key_of(incoming, "mode");
    let kind = key_of(incoming, "kind");
    let Some(old) = existing.filter(|o| key_of(o, "kind") == kind && (mode == "merge" || mode == "append")) else {
        let mut v = incoming.clone();
        v["mode"] = json!("replace");
        return Ok(v);
    };
    let mut out = old.clone();
    if let Some(title) = incoming.get("title").filter(|t| !t.is_null()) {
        out["title"] = title.clone();
    }
    match kind.as_str() {
        "diagram" => {
            let nodes = upsert(arr(&old, "nodes"), arr(incoming, "nodes"), |n| key_of(n, "id"));
            let groups = upsert(arr(&old, "groups"), arr(incoming, "groups"), |g| key_of(g, "id"));
            let edge_key = |e: &Value| format!("{}\u{0}{}\u{0}{}", key_of(e, "from"), key_of(e, "to"), key_of(e, "label"));
            let ids: Vec<String> = nodes.iter().map(|n| key_of(n, "id")).collect();
            let edges: Vec<Value> = upsert(arr(&old, "edges"), arr(incoming, "edges"), edge_key)
                .into_iter()
                .filter(|e| ids.contains(&key_of(e, "from")) && ids.contains(&key_of(e, "to")))
                .collect();
            if nodes.len() > MAX_NODES || edges.len() > MAX_EDGES || groups.len() > MAX_GROUPS {
                return Err(format!("view {} is full ({MAX_NODES} nodes, {MAX_EDGES} edges)", key_of(&old, "id")));
            }
            out["nodes"] = json!(nodes);
            out["edges"] = json!(edges);
            out["groups"] = json!(groups);
        }
        "table" => {
            let columns = upsert(arr(&old, "columns"), arr(incoming, "columns"), |c| key_of(c, "key"));
            let mut rows = arr(&old, "rows");
            rows.extend(arr(incoming, "rows"));
            if rows.len() > MAX_ROWS {
                return Err(format!("view {} is full ({MAX_ROWS} rows)", key_of(&old, "id")));
            }
            out["columns"] = json!(columns);
            out["rows"] = json!(rows);
        }
        _ => return Err(format!("unknown view kind '{kind}'")),
    }
    Ok(out)
}

/// Save a view tool's output into `project`. Returns the saved view.
pub fn save(project: &Path, incoming: &Value) -> Result<Value, String> {
    let id = key_of(incoming, "id");
    let path = path_of(project, &id).ok_or_else(|| format!("bad view id '{id}'"))?;
    let _guard = WRITE.lock().unwrap_or_else(|e| e.into_inner());
    let existing = std::fs::read_to_string(&path).ok().and_then(|s| serde_json::from_str(&s).ok());
    let mut view = combine(existing, incoming)?;
    view["updated"] = json!(projects::now());
    std::fs::create_dir_all(dir_of(project)).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(&view).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    Ok(view)
}

#[derive(Serialize, Debug)]
pub struct ViewInfo {
    pub id: String,
    pub kind: String,
    pub title: Option<String>,
    pub layout: Option<String>,
    pub items: usize,
    pub updated: u64,
}

/// The project's views, most recently changed first.
pub fn list(project: &Path) -> Vec<ViewInfo> {
    let Ok(read) = std::fs::read_dir(dir_of(project)) else { return Vec::new() };
    let mut out: Vec<ViewInfo> = read
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let id = name.strip_suffix(".json")?;
            let v: Value = serde_json::from_str(&std::fs::read_to_string(path_of(project, id)?).ok()?).ok()?;
            let kind = key_of(&v, "kind");
            let items = arr(&v, if kind == "table" { "rows" } else { "nodes" }).len();
            Some(ViewInfo {
                id: id.to_string(),
                title: v.get("title").and_then(Value::as_str).map(str::to_string),
                layout: v.get("layout").and_then(Value::as_str).map(str::to_string),
                updated: v.get("updated").and_then(Value::as_u64).unwrap_or(0),
                kind,
                items,
            })
        })
        .collect();
    out.sort_by(|a, b| b.updated.cmp(&a.updated).then_with(|| a.id.cmp(&b.id)));
    out
}

pub fn load(project: &Path, id: &str) -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(path_of(project, id)?).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diagram(mode: &str, nodes: Value, edges: Value) -> Value {
        json!({"id": "map", "kind": "diagram", "title": "Map", "layout": "layered", "mode": mode, "nodes": nodes, "edges": edges, "groups": []})
    }

    #[test]
    fn a_diagram_grows_by_merge_and_resets_by_replace() {
        let dir = tempfile::tempdir().unwrap();
        save(dir.path(), &diagram("replace", json!([{"id": "a"}, {"id": "b"}]), json!([{"from": "a", "to": "b"}]))).unwrap();
        let v = save(
            dir.path(),
            &diagram("merge", json!([{"id": "b", "label": "B!"}, {"id": "c"}]), json!([{"from": "b", "to": "c"}, {"from": "c", "to": "gone"}])),
        )
        .unwrap();
        assert_eq!(v["nodes"].as_array().unwrap().len(), 3);
        assert_eq!(v["nodes"][1]["label"], "B!", "a merged node updates in place");
        assert_eq!(v["edges"].as_array().unwrap().len(), 2, "an edge to a missing node is dropped");
        let v = save(dir.path(), &diagram("replace", json!([{"id": "z"}]), json!([]))).unwrap();
        assert_eq!(v["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(list(dir.path())[0].id, "map");
        assert_eq!(load(dir.path(), "map").unwrap()["nodes"][0]["id"], "z");
    }

    #[test]
    fn a_table_appends_rows_and_a_full_view_refuses_more() {
        let dir = tempfile::tempdir().unwrap();
        let table = |mode: &str, n: usize| {
            let rows: Vec<Value> = (0..n).map(|i| json!({"k": i})).collect();
            json!({"id": "t", "kind": "table", "mode": mode, "columns": [{"key": "k"}], "rows": rows})
        };
        save(dir.path(), &table("replace", 2)).unwrap();
        assert_eq!(save(dir.path(), &table("append", 3)).unwrap()["rows"].as_array().unwrap().len(), 5);
        assert!(save(dir.path(), &table("append", MAX_ROWS)).is_err());
        assert_eq!(load(dir.path(), "t").unwrap()["rows"].as_array().unwrap().len(), 5, "the saved view is kept");
    }

    #[test]
    fn a_bad_id_never_becomes_a_path() {
        let dir = tempfile::tempdir().unwrap();
        for id in ["", "../x", "a/b", "a.json"] {
            assert!(save(dir.path(), &json!({"id": id, "kind": "table", "mode": "replace"})).is_err(), "{id}");
        }
        assert!(load(dir.path(), "../x").is_none());
    }
}

//! View tools: `Diagram` (nodes and edges) and `Table` (typed rows).
//!
//! Like [`super::chart::Chart`] these only put something in front of the user;
//! they touch nothing, so they are never gated. Each echoes a validated spec
//! (`data.view`) that the host draws and may save under `view.id`; with
//! `mode = merge` (Diagram) or `append` (Table) a host adds the call to the view
//! it already has, so a map can grow over a run. The model gets a short summary
//! instead of its own spec back ([`slim_view_result_for_model`]).

use serde_json::{json, Map, Value};

use super::{Tool, ToolResult};

pub const VIEW_TOOLS: &[&str] = &["Diagram", "Table"];

const LAYOUTS: &[&str] = &["layered", "tree", "radial", "grid", "bubble"];
const EDGE_STYLES: &[&str] = &["solid", "dashed", "flow"];
const COLUMN_TYPES: &[&str] = &["text", "number", "status", "severity", "link", "code"];
const MAX_NODES: usize = 400;
const MAX_EDGES: usize = 1_200;
const MAX_GROUPS: usize = 60;
const MAX_COLUMNS: usize = 20;
const MAX_ROWS: usize = 1_000;
const MAX_ID: usize = 64;
const MAX_LABEL: usize = 80;
const MAX_NOTE: usize = 300;
const MAX_CELL: usize = 300;

/// At most `n` characters; never cuts inside a character (pitfall #1).
fn clip(s: &str, n: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= n {
        return s.to_string();
    }
    let mut out: String = s.chars().take(n.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn text(v: &Value, key: &str, n: usize) -> Option<String> {
    v.get(key).and_then(Value::as_str).map(|s| clip(s, n)).filter(|s| !s.is_empty())
}

/// A view id a host can use as a file name: lowercase letters, digits, `-`, `_`.
fn view_id(raw: Option<&str>, title: Option<&str>, fallback: &str) -> String {
    let source = raw.or(title).unwrap_or(fallback).to_lowercase();
    let mut id = String::new();
    for c in source.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            id.push(c);
        } else if !id.ends_with('-') {
            id.push('-');
        }
        if id.len() >= 48 {
            break;
        }
    }
    let id = id.trim_matches('-').to_string();
    if id.is_empty() { fallback.to_string() } else { id }
}

/// A link from an item to what it stands for: a file (and line), a page, a
/// finding or a recorded request. Unknown keys are dropped.
fn link(v: Option<&Value>) -> Result<Option<Value>, String> {
    let Some(v) = v.filter(|v| !v.is_null()) else { return Ok(None) };
    let obj = v.as_object().ok_or("`ref` must be an object like {\"file\": \"src/a.rs\", \"line\": 12}")?;
    let mut out = Map::new();
    if let Some(file) = obj.get("file").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        out.insert("file".into(), json!(clip(file, 300)));
        if let Some(line) = obj.get("line").and_then(Value::as_u64).filter(|l| *l > 0) {
            out.insert("line".into(), json!(line));
        }
    }
    if let Some(url) = obj.get("url").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
        let lower = url.to_ascii_lowercase();
        if !(lower.starts_with("http://") || lower.starts_with("https://")) {
            return Err(format!("`ref.url` must start with http:// or https:// (got {})", clip(url, 60)));
        }
        out.insert("url".into(), json!(clip(url, 500)));
    }
    for key in ["finding", "exchange"] {
        if let Some(id) = obj.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            out.insert(key.into(), json!(clip(id, MAX_ID)));
        }
    }
    Ok((!out.is_empty()).then_some(Value::Object(out)))
}

fn fail(name: &str, msg: impl Into<String>) -> ToolResult {
    ToolResult { name: name.into(), ok: false, data: json!({ "error": msg.into() }) }
}

// ── Diagram ──────────────────────────────────────────────────────────────────

pub struct Diagram;

impl Diagram {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Diagram {
    fn default() -> Self {
        Self::new()
    }
}

fn diagram_spec(args: &Value) -> Result<Value, String> {
    let title = text(args, "title", MAX_LABEL);
    let layout = args.get("layout").and_then(Value::as_str).unwrap_or("layered").trim().to_lowercase();
    if !LAYOUTS.contains(&layout.as_str()) {
        return Err(format!("unknown layout '{layout}': use one of {}", LAYOUTS.join(", ")));
    }
    let mode = args.get("mode").and_then(Value::as_str).unwrap_or("replace").trim().to_lowercase();
    if mode != "replace" && mode != "merge" {
        return Err("`mode` must be replace or merge".into());
    }
    let empty = Vec::new();
    let raw_nodes = args.get("nodes").and_then(Value::as_array).unwrap_or(&empty);
    let raw_edges = args.get("edges").and_then(Value::as_array).unwrap_or(&empty);
    let raw_groups = args.get("groups").and_then(Value::as_array).unwrap_or(&empty);
    if raw_nodes.is_empty() && !(mode == "merge" && !raw_edges.is_empty()) {
        return Err("`nodes` is empty: give at least one {id, label}".into());
    }
    if raw_nodes.len() > MAX_NODES || raw_edges.len() > MAX_EDGES || raw_groups.len() > MAX_GROUPS {
        return Err(format!(
            "too big: at most {MAX_NODES} nodes, {MAX_EDGES} edges and {MAX_GROUPS} groups per call. \
             Group detail into fewer nodes, or split it into several views"
        ));
    }

    let mut groups: Vec<Value> = Vec::new();
    let mut group_ids: Vec<String> = Vec::new();
    for g in raw_groups {
        let id = text(g, "id", MAX_ID).ok_or("every group needs an `id`")?;
        if group_ids.contains(&id) {
            continue;
        }
        let label = text(g, "label", MAX_LABEL).unwrap_or_else(|| id.clone());
        let mut out = json!({ "id": id, "label": label });
        if let Some(parent) = text(g, "parent", MAX_ID) {
            out["parent"] = json!(parent);
        }
        group_ids.push(id);
        groups.push(out);
    }

    let mut ids: Vec<String> = Vec::with_capacity(raw_nodes.len());
    let mut nodes = Vec::with_capacity(raw_nodes.len());
    for n in raw_nodes {
        let id = text(n, "id", MAX_ID).ok_or("every node needs an `id`")?;
        if ids.contains(&id) {
            return Err(format!("node id '{id}' is used twice; ids must be unique"));
        }
        let mut out = json!({ "id": id, "label": text(n, "label", MAX_LABEL).unwrap_or_else(|| id.clone()) });
        for (key, max) in [("kind", 40), ("note", MAX_NOTE), ("status", 40)] {
            if let Some(v) = text(n, key, max) {
                out[key] = json!(v);
            }
        }
        if let Some(group) = text(n, "group", MAX_ID) {
            // A group named only on its nodes is created, so a model need not list it.
            if !group_ids.contains(&group) && groups.len() < MAX_GROUPS {
                groups.push(json!({ "id": group, "label": group }));
                group_ids.push(group.clone());
            }
            out["group"] = json!(group);
        }
        if let Some(size) = n.get("size").and_then(Value::as_f64) {
            if !size.is_finite() || size < 0.0 {
                return Err(format!("node '{id}': `size` must be a number of 0 or more"));
            }
            out["size"] = json!(size);
        }
        if let Some(r) = link(n.get("ref")).map_err(|e| format!("node '{id}': {e}"))? {
            out["ref"] = r;
        }
        ids.push(id);
        nodes.push(out);
    }

    let mut edges = Vec::with_capacity(raw_edges.len());
    for e in raw_edges {
        let from = text(e, "from", MAX_ID).ok_or("every edge needs `from` and `to`")?;
        let to = text(e, "to", MAX_ID).ok_or("every edge needs `from` and `to`")?;
        // In merge mode an edge may point at a node an earlier call drew.
        if mode == "replace" {
            for end in [&from, &to] {
                if !ids.contains(end) {
                    return Err(format!("edge {from} → {to}: no node with id '{end}'"));
                }
            }
        }
        let mut out = json!({ "from": from, "to": to });
        if let Some(label) = text(e, "label", MAX_LABEL) {
            out["label"] = json!(label);
        }
        if let Some(style) = e.get("style").and_then(Value::as_str) {
            if !EDGE_STYLES.contains(&style) {
                return Err(format!("edge {from} → {to}: `style` must be one of {}", EDGE_STYLES.join(", ")));
            }
            out["style"] = json!(style);
        }
        if let Some(value) = e.get("value").and_then(Value::as_f64) {
            if !value.is_finite() || value < 0.0 {
                return Err(format!("edge {from} → {to}: `value` must be a number of 0 or more"));
            }
            out["value"] = json!(value);
        }
        edges.push(out);
    }

    Ok(json!({
        "id": view_id(args.get("view_id").and_then(Value::as_str), title.as_deref(), "diagram"),
        "kind": "diagram",
        "title": title,
        "layout": layout,
        "mode": mode,
        "nodes": nodes,
        "edges": edges,
        "groups": groups,
    }))
}

#[async_trait::async_trait]
impl Tool for Diagram {
    fn name(&self) -> &'static str {
        "Diagram"
    }

    fn description(&self) -> &'static str {
        "Draw a structure for the user: how parts connect (services, modules, hosts, \
         devices, endpoints, data flows). Nodes and edges, optional groups (boxes). \
         layout: layered (flows, architecture), tree, radial (around one centre), grid, \
         or bubble (packed circles: `size` = weight, `group` = what contains it; good \
         for relations and inventories). An edge with style=flow shows data moving along \
         it, and its `value` sets how thick it is (how much flows). Give a node a `ref` \
         so the user can open what it stands for. Keep the same `view_id` and use mode=merge to add to a map \
         over several calls. Shows a picture to the user; returns a short summary."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"title": "Checkout service", "layout": "layered", "view_id": "checkout", "mode": "replace", "nodes": [{"id": "web", "label": "Web app", "kind": "client"}, {"id": "api", "label": "API", "group": "backend", "ref": {"file": "src/api.rs", "line": 1}}], "edges": [{"from": "web", "to": "api", "label": "HTTPS"}], "groups": [{"id": "backend", "label": "Backend"}]}"#
    }

    fn parameters(&self) -> Value {
        let r#ref = json!({
            "type": "object",
            "description": "What this stands for: a file (and line), a page, a finding id or a recorded request id",
            "properties": {
                "file": {"type": "string"}, "line": {"type": "integer"}, "url": {"type": "string"},
                "finding": {"type": "string"}, "exchange": {"type": "string"}
            },
            "additionalProperties": false
        });
        json!({
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "layout": {"type": "string", "enum": LAYOUTS},
                "view_id": {"type": "string", "description": "Name of the view; reuse it with mode=merge to add to it"},
                "mode": {"type": "string", "enum": ["replace", "merge"]},
                "nodes": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"}, "label": {"type": "string"}, "kind": {"type": "string"},
                            "group": {"type": "string"}, "note": {"type": "string"}, "status": {"type": "string"},
                            "size": {"type": "number"}, "ref": r#ref
                        },
                        "required": ["id"],
                        "additionalProperties": false
                    }
                },
                "edges": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "from": {"type": "string"}, "to": {"type": "string"}, "label": {"type": "string"},
                            "style": {"type": "string", "enum": EDGE_STYLES}, "value": {"type": "number"}
                        },
                        "required": ["from", "to"],
                        "additionalProperties": false
                    }
                },
                "groups": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {"id": {"type": "string"}, "label": {"type": "string"}, "parent": {"type": "string"}},
                        "required": ["id"],
                        "additionalProperties": false
                    }
                }
            },
            "required": ["nodes"],
            "additionalProperties": false
        })
    }

    async fn run(&self, args: Value) -> ToolResult {
        match diagram_spec(&args) {
            Ok(view) => ToolResult { name: "Diagram".into(), ok: true, data: json!({ "view": view }) },
            Err(e) => fail("Diagram", e),
        }
    }
}

// ── Table ────────────────────────────────────────────────────────────────────

pub struct Table;

impl Table {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Table {
    fn default() -> Self {
        Self::new()
    }
}

fn cell(v: &Value) -> Value {
    match v {
        Value::Null | Value::Bool(_) => v.clone(),
        Value::Number(n) if n.as_f64().is_some_and(f64::is_finite) => v.clone(),
        Value::String(s) => json!(clip(s, MAX_CELL)),
        other => json!(clip(&other.to_string(), MAX_CELL)),
    }
}

fn table_spec(args: &Value) -> Result<Value, String> {
    let title = text(args, "title", MAX_LABEL);
    let mode = args.get("mode").and_then(Value::as_str).unwrap_or("replace").trim().to_lowercase();
    if mode != "replace" && mode != "append" {
        return Err("`mode` must be replace or append".into());
    }
    let raw_cols = args.get("columns").and_then(Value::as_array).ok_or("`columns` is required: [{key, label, type}]")?;
    if raw_cols.is_empty() || raw_cols.len() > MAX_COLUMNS {
        return Err(format!("give 1 to {MAX_COLUMNS} columns"));
    }
    let mut keys: Vec<String> = Vec::new();
    let mut columns = Vec::new();
    for c in raw_cols {
        let key = text(c, "key", MAX_ID).ok_or("every column needs a `key`")?;
        if key == "ref" {
            return Err("`ref` is reserved for a row's link; name the column something else".into());
        }
        if keys.contains(&key) {
            return Err(format!("column '{key}' is listed twice"));
        }
        let kind = c.get("type").and_then(Value::as_str).unwrap_or("text").to_lowercase();
        if !COLUMN_TYPES.contains(&kind.as_str()) {
            return Err(format!("column '{key}': type must be one of {}", COLUMN_TYPES.join(", ")));
        }
        columns.push(json!({ "key": key, "label": text(c, "label", MAX_LABEL).unwrap_or_else(|| key.clone()), "type": kind }));
        keys.push(key);
    }
    let raw_rows = args.get("rows").and_then(Value::as_array).ok_or("`rows` is required: [{<column key>: value}]")?;
    if raw_rows.is_empty() {
        return Err("`rows` is empty".into());
    }
    if raw_rows.len() > MAX_ROWS {
        return Err(format!("at most {MAX_ROWS} rows per call; use mode=append to add more"));
    }
    let mut rows = Vec::with_capacity(raw_rows.len());
    for (i, r) in raw_rows.iter().enumerate() {
        let obj = r.as_object().ok_or_else(|| format!("row {}: must be an object keyed by column", i + 1))?;
        let mut out = Map::new();
        for key in &keys {
            if let Some(v) = obj.get(key) {
                out.insert(key.clone(), cell(v));
            }
        }
        if let Some(l) = link(obj.get("ref")).map_err(|e| format!("row {}: {e}", i + 1))? {
            out.insert("ref".into(), l);
        }
        rows.push(Value::Object(out));
    }
    Ok(json!({
        "id": view_id(args.get("view_id").and_then(Value::as_str), title.as_deref(), "table"),
        "kind": "table",
        "title": title,
        "mode": mode,
        "columns": columns,
        "rows": rows,
    }))
}

#[async_trait::async_trait]
impl Tool for Table {
    fn name(&self) -> &'static str {
        "Table"
    }

    fn description(&self) -> &'static str {
        "Show the user a sortable, filterable table: inventories and lists too long for \
         text (endpoints, hosts, dependencies, files, accounts). Columns have a key, label \
         and type (text, number, status, severity, link, code); rows are objects keyed by \
         column. A row may carry `ref` (file/line, url, finding or request id) so the user \
         can open it. Keep the same `view_id` with mode=append to add rows later."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"title": "Endpoints", "view_id": "endpoints", "mode": "replace", "columns": [{"key": "path", "label": "Path", "type": "code"}, {"key": "status", "label": "Status", "type": "status"}], "rows": [{"path": "/api/users", "status": "ok", "ref": {"url": "https://app.example.test/api/users"}}]}"#
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "view_id": {"type": "string"},
                "mode": {"type": "string", "enum": ["replace", "append"]},
                "columns": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "key": {"type": "string"}, "label": {"type": "string"},
                            "type": {"type": "string", "enum": COLUMN_TYPES}
                        },
                        "required": ["key"],
                        "additionalProperties": false
                    }
                },
                "rows": {"type": "array", "items": {"type": "object"}}
            },
            "required": ["columns", "rows"],
            "additionalProperties": false
        })
    }

    async fn run(&self, args: Value) -> ToolResult {
        match table_spec(&args) {
            Ok(view) => ToolResult { name: "Table".into(), ok: true, data: json!({ "view": view }) },
            Err(e) => fail("Table", e),
        }
    }
}

/// What the model gets back from a view tool: a summary, not its own spec (a
/// 400-node map re-sent every turn would crowd its context for nothing).
pub fn slim_view_result_for_model(result: &ToolResult) -> Option<ToolResult> {
    if !result.ok || !VIEW_TOOLS.contains(&result.name.as_str()) {
        return None;
    }
    let view = result.data.get("view")?;
    let count = |k: &str| view.get(k).and_then(Value::as_array).map_or(0, Vec::len);
    let mut data = json!({
        "view_id": view.get("id"),
        "mode": view.get("mode"),
        "shown": "drawn for the user (Views); they can click items open",
    });
    if result.name == "Diagram" {
        data["nodes"] = json!(count("nodes"));
        data["edges"] = json!(count("edges"));
    } else {
        data["rows"] = json!(count("rows"));
    }
    Some(ToolResult { name: result.name.clone(), ok: true, data })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_diagram_is_validated_and_normalised() {
        let r = Diagram::new()
            .run(json!({
                "title": "Checkout Service!",
                "layout": "BUBBLE",
                "nodes": [
                    {"id": "web", "label": "Web"},
                    {"id": "api", "group": "backend", "size": 3, "ref": {"file": "src/api.rs", "line": 4, "bogus": 1}}
                ],
                "edges": [{"from": "web", "to": "api", "label": "HTTPS"}]
            }))
            .await;
        assert!(r.ok, "{:?}", r.data);
        let v = &r.data["view"];
        assert_eq!(v["id"], "checkout-service");
        assert_eq!(v["layout"], "bubble");
        assert_eq!(v["groups"][0]["id"], "backend", "a group named on a node is created");
        assert_eq!(v["nodes"][1]["ref"], json!({"file": "src/api.rs", "line": 4}));
        assert_eq!(v["nodes"][1]["label"], "api", "a missing label falls back to the id");
    }

    #[tokio::test]
    async fn a_bad_diagram_says_what_to_fix() {
        let cases = [
            (json!({"nodes": []}), "empty"),
            (json!({"nodes": [{"id": "a"}, {"id": "a"}]}), "twice"),
            (json!({"nodes": [{"id": "a"}], "edges": [{"from": "a", "to": "b"}]}), "no node with id 'b'"),
            (json!({"layout": "spiral", "nodes": [{"id": "a"}]}), "unknown layout"),
            (json!({"nodes": [{"id": "a", "ref": {"url": "file:///etc/passwd"}}]}), "http"),
            (json!({"nodes": [{"id": "a", "size": -1}]}), "size"),
        ];
        for (args, want) in cases {
            let r = Diagram::new().run(args.clone()).await;
            assert!(!r.ok, "{args} should fail");
            let msg = r.data["error"].as_str().unwrap();
            assert!(msg.contains(want), "{args}: {msg}");
        }
        let too_many: Vec<Value> = (0..=MAX_NODES).map(|i| json!({"id": format!("n{i}")})).collect();
        assert!(!Diagram::new().run(json!({"nodes": too_many})).await.ok);
    }

    #[tokio::test]
    async fn a_flow_edge_carries_its_volume() {
        let nodes = json!([{"id": "a"}, {"id": "b"}]);
        let ok = Diagram::new().run(json!({"nodes": nodes, "edges": [{"from": "a", "to": "b", "style": "flow", "value": 12.5}]})).await;
        assert!(ok.ok, "{:?}", ok.data);
        assert_eq!(ok.data["view"]["edges"][0]["value"], 12.5);
        let bad = Diagram::new().run(json!({"nodes": nodes, "edges": [{"from": "a", "to": "b", "value": -1}]})).await;
        assert!(!bad.ok);
    }

    #[tokio::test]
    async fn merge_may_point_at_nodes_drawn_before() {
        let r = Diagram::new()
            .run(json!({"view_id": "map", "mode": "merge", "edges": [{"from": "old", "to": "older"}]}))
            .await;
        assert!(r.ok, "{:?}", r.data);
        assert_eq!(r.data["view"]["mode"], "merge");
    }

    #[test]
    fn long_text_is_clipped_on_a_character_boundary() {
        let label = "\u{4e2d}".repeat(200);
        let spec = diagram_spec(&json!({"nodes": [{"id": "a", "label": label}]})).unwrap();
        let got = spec["nodes"][0]["label"].as_str().unwrap();
        assert_eq!(got.chars().count(), MAX_LABEL);
        assert!(got.ends_with('…'));
    }

    #[tokio::test]
    async fn a_table_keeps_known_columns_and_links() {
        let r = Table::new()
            .run(json!({
                "title": "Endpoints",
                "columns": [{"key": "path", "type": "code"}, {"key": "hits", "type": "number"}],
                "rows": [{"path": "/a", "hits": 3, "extra": "dropped", "ref": {"url": "https://x.test/a"}}, {"path": {"nested": true}}]
            }))
            .await;
        assert!(r.ok, "{:?}", r.data);
        let rows = &r.data["view"]["rows"];
        assert_eq!(rows[0], json!({"path": "/a", "hits": 3, "ref": {"url": "https://x.test/a"}}));
        assert_eq!(rows[1]["path"], "{\"nested\":true}", "objects become text");
        assert!(!Table::new().run(json!({"columns": [{"key": "ref"}], "rows": [{}]})).await.ok);
        assert!(!Table::new().run(json!({"columns": [{"key": "a", "type": "chart"}], "rows": [{}]})).await.ok);
    }

    #[tokio::test]
    async fn the_model_gets_a_summary_not_the_spec() {
        let r = Diagram::new().run(json!({"view_id": "m", "nodes": [{"id": "a"}, {"id": "b"}], "edges": [{"from": "a", "to": "b"}]})).await;
        let slim = slim_view_result_for_model(&r).unwrap();
        assert_eq!(slim.data["nodes"], 2);
        assert_eq!(slim.data["edges"], 1);
        assert!(slim.data.get("view").is_none());
        assert!(slim_view_result_for_model(&fail("Diagram", "x")).is_none());
    }
}

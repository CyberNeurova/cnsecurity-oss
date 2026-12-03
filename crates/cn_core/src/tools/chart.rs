//! `Chart` tool — the agent renders a DATA VISUALIZATION (bar / line / pie /
//! area).
//!
//! Unlike a markdown table (which just reshapes text), this lets the model
//! CHOOSE — when numeric data is clearer as a picture than as text — to emit a
//! validated chart SPEC, which the desktop draws as a real chart in the tool
//! card. No side effects: it's a render directive, not a machine-mutating
//! action, so it's never permission-gated. The agent decides WHEN to call it and
//! WHAT to chart (the system prompt nudges: comparisons, distributions, trends,
//! counts — not for one or two trivial numbers).

use serde::{Deserialize, Serialize};

use super::{Tool, ToolResult};

/// Accepted chart kinds. Kept small + render-able with a lightweight SVG drawer
/// on the desktop (no charting dependency).
const KINDS: &[&str] = &["bar", "line", "pie", "area"];

/// One labelled value. `value` is the magnitude; `label` is the category /
/// x-axis tick / pie slice name.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DataPoint {
    label: String,
    value: f64,
}

#[derive(Debug, Clone, Deserialize)]
struct ChartArgs {
    /// One of [`KINDS`].
    kind: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    x_label: Option<String>,
    #[serde(default)]
    y_label: Option<String>,
    /// The series: labelled values. At least one point; numeric values.
    data: Vec<DataPoint>,
}

pub struct Chart;

impl Chart {
    pub fn new() -> Self {
        Self
    }
}

impl Default for Chart {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for Chart {
    fn name(&self) -> &'static str {
        "Chart"
    }

    fn description(&self) -> &'static str {
        "Render a chart to VISUALIZE data: kind = bar | line | pie | area, plus a \
         title and an array of {label, value} points. Call this — instead of (or \
         alongside) a text table — when numeric data is easier to grasp as a \
         picture: comparisons, distributions over categories, trends, counts. \
         Don't chart one or two trivial numbers. Values must be numeric."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"kind": "bar", "title": "Files by language", "x_label": "Language", "y_label": "Files", "data": [{"label": "Python", "value": 24}, {"label": "Rust", "value": 12}, {"label": "TS", "value": 8}]}"#
    }

    fn parameters(&self) -> serde_json::Value {
        // `data` is an ARRAY of numeric points — the string default can't express it.
        serde_json::json!({
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["bar", "line", "pie", "area"]},
                "title": {"type": "string"},
                "x_label": {"type": "string"},
                "y_label": {"type": "string"},
                "data": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "label": {"type": "string"},
                            "value": {"type": "number"}
                        },
                        "required": ["label", "value"]
                    }
                }
            },
            "required": ["kind", "data"],
            "additionalProperties": false
        })
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let err = |msg: String| ToolResult {
            name: "Chart".to_string(),
            ok: false,
            data: serde_json::json!({ "error": msg }),
        };
        let parsed: ChartArgs = match serde_json::from_value(args) {
            Ok(p) => p,
            Err(e) => return err(format!("invalid chart args: {e}")),
        };
        let kind = parsed.kind.trim().to_lowercase();
        if !KINDS.contains(&kind.as_str()) {
            return err(format!(
                "unknown chart kind '{}' — use one of: bar, line, pie, area",
                parsed.kind
            ));
        }
        if parsed.data.is_empty() {
            return err("chart `data` is empty — provide at least one {label, value}".to_string());
        }
        if parsed.data.iter().any(|p| !p.value.is_finite()) {
            return err("chart values must be finite numbers".to_string());
        }
        // Echo the validated spec; the desktop renders it. `rendered:true` lets a
        // text-only consumer (CLI/log) see that a chart was produced.
        ToolResult {
            name: "Chart".to_string(),
            ok: true,
            data: serde_json::json!({
                "kind": kind,
                "title": parsed.title,
                "x_label": parsed.x_label,
                "y_label": parsed.y_label,
                "data": parsed.data,
                "points": parsed.data.len(),
                "rendered": true,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn valid_bar_chart_echoes_spec() {
        let r = Chart::new()
            .run(serde_json::json!({
                "kind": "BAR",
                "title": "Files",
                "data": [{"label": "py", "value": 24.0}, {"label": "rs", "value": 12.0}]
            }))
            .await;
        assert!(r.ok);
        assert_eq!(r.data["kind"], "bar"); // normalized lowercase
        assert_eq!(r.data["points"], 2);
        assert_eq!(r.data["data"][0]["label"], "py");
    }

    #[tokio::test]
    async fn rejects_bad_kind_and_empty_data() {
        let bad_kind = Chart::new()
            .run(serde_json::json!({"kind": "donut", "data": [{"label": "a", "value": 1}]}))
            .await;
        assert!(!bad_kind.ok);
        let empty = Chart::new().run(serde_json::json!({"kind": "bar", "data": []})).await;
        assert!(!empty.ok);
    }
}

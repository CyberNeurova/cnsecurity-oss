//! Vulnerability chains: findings that together make one larger attack
//! (`chains.jsonl` in the workdir, one JSON object per line, append-only).
//!
//! A chain is recorded with `ChainsWrite` once the findings it joins are
//! recorded: each step names a finding by id, so a chain can only be built
//! from findings that passed `FindingsWrite`'s proof checks. Hosts show them
//! as a chain explorer and in the report.

use async_trait::async_trait;
use cn_core::tools::{Tool, ToolResult};
use serde::{Deserialize, Serialize};

use crate::findings::{append_line, now_rfc3339, read_all, short_id};

pub const CHAINS_FILE: &str = "chains.jsonl";
/// A chain is at least two findings; past this many it's a story, not a chain.
const MAX_STEPS: usize = 12;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct Chain {
    pub id: String,
    pub ts: String,
    pub title: String,
    pub severity: String,
    /// How sure the agent is that the steps really connect, 0–100.
    pub confidence: u8,
    /// How the steps combine, in a few sentences.
    pub story: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<String>,
    pub steps: Vec<ChainStep>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ChainStep {
    /// The finding's id, as FindingsWrite/FindingsRead gave it.
    pub finding: String,
    /// What the attacker does at this step.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

fn chains_path() -> std::path::PathBuf {
    cn_core::tool_cwd::resolve(CHAINS_FILE)
}

/// The chains recorded so far in the workdir.
pub fn read_chains_in(dir: &std::path::Path) -> Vec<Chain> {
    std::fs::read_to_string(dir.join(CHAINS_FILE))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect()
}

pub struct ChainsWrite {
    run: Option<String>,
}

impl ChainsWrite {
    pub fn for_run(run: Option<String>) -> Self {
        Self { run }
    }
}

#[derive(Deserialize)]
struct Args {
    #[serde(default)]
    title: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    confidence: Option<serde_json::Value>,
    #[serde(default)]
    story: String,
    #[serde(default)]
    impact: Option<String>,
    #[serde(default)]
    steps: Option<serde_json::Value>,
}

/// 0–100 from a number, "85", "85%", or high/medium/low.
fn confidence_of(v: Option<&serde_json::Value>) -> u8 {
    let Some(v) = v else { return 50 };
    if let Some(n) = v.as_f64() {
        let n = if n <= 1.0 && n > 0.0 { n * 100.0 } else { n };
        return n.clamp(0.0, 100.0).round() as u8;
    }
    let s = v.as_str().unwrap_or("").trim().trim_end_matches('%').to_ascii_lowercase();
    s.parse::<f64>().map(|n| n.clamp(0.0, 100.0).round() as u8).unwrap_or(match s.as_str() {
        "high" => 85,
        "low" => 30,
        _ => 50,
    })
}

/// The steps as given (a list, or a list sent as a JSON string): `{finding,
/// note}` objects, or bare ids. Notes are cut by characters (pitfall #1).
fn steps_of(v: Option<&serde_json::Value>) -> Vec<ChainStep> {
    let parsed = v.and_then(|v| v.as_str()).and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
    let Some(items) = parsed.as_ref().or(v).and_then(|v| v.as_array()) else { return Vec::new() };
    items
        .iter()
        .filter_map(|it| {
            let finding = it.as_str().or_else(|| it.get("finding").and_then(|f| f.as_str()))?.trim().trim_start_matches('#').to_string();
            let note = it.get("note").and_then(|n| n.as_str()).map(|n| n.trim().chars().take(300).collect::<String>()).filter(|n| !n.is_empty());
            (!finding.is_empty()).then_some(ChainStep { finding, note })
        })
        .collect()
}

#[async_trait]
impl Tool for ChainsWrite {
    fn name(&self) -> &'static str {
        "ChainsWrite"
    }

    fn description(&self) -> &'static str {
        "Record a vulnerability chain: two or more recorded findings that together make one larger \
         attack (secret disclosed → admin access → command injection). Record the findings first \
         (FindingsWrite); each step names one by its `id` (FindingsRead lists them), in attack \
         order, with a short `note` of what the attacker does there. Only chain findings that \
         really connect: say how in `story`."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"title": "Source disclosure → admin access → RCE", "severity": "critical", "confidence": 90, "story": "The /source endpoint leaks ADMIN_SECRET, which opens /admin, whose ping tool runs shell commands.", "impact": "Full takeover of the server.", "steps": [{"finding": "a1b2c3d4", "note": "GET /source reveals ADMIN_SECRET"}, {"finding": "e5f6a7b8", "note": "GET /ping?host=;id runs commands"}]}"#
    }

    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {
                "title": { "type": "string", "description": "the chain in a line: step → step → outcome" },
                "severity": { "type": "string", "enum": ["critical", "high", "medium", "low"] },
                "confidence": { "type": "integer", "description": "0-100: how sure the steps really connect" },
                "story": { "type": "string", "description": "how the steps combine" },
                "impact": { "type": "string", "description": "what the whole chain gives an attacker" },
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "finding": { "type": "string", "description": "a recorded finding's id" },
                            "note": { "type": "string", "description": "what the attacker does at this step" }
                        },
                        "required": ["finding"]
                    }
                }
            },
            "required": ["title", "severity", "story", "steps"]
        })
    }

    fn needs_approval(&self, _args: &serde_json::Value) -> bool {
        false
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let refuse = |e: String| ToolResult { name: "ChainsWrite".into(), ok: false, data: serde_json::json!({ "error": e }) };
        let a: Args = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return refuse(format!("invalid arguments: {e}")),
        };
        let severity = a.severity.trim().to_ascii_lowercase();
        if !["critical", "high", "medium", "low"].contains(&severity.as_str()) {
            return refuse("`severity` is critical, high, medium or low".into());
        }
        let (title, story) = (a.title.trim().to_string(), a.story.trim().to_string());
        if title.is_empty() || story.is_empty() {
            return refuse("give the chain a `title` and say in `story` how its steps combine".into());
        }
        let steps = steps_of(a.steps.as_ref());
        if steps.len() < 2 {
            return refuse("a chain joins two or more recorded findings: give `steps`, each `{\"finding\": \"<id>\", \"note\": \"…\"}`".into());
        }
        if steps.len() > MAX_STEPS {
            return refuse(format!("at most {MAX_STEPS} steps: keep the steps that carry the attack"));
        }
        // Every step must be a finding that was recorded (and so passed its proof checks).
        let (known, _) = read_all();
        let unknown: Vec<&str> = steps.iter().map(|s| s.finding.as_str()).filter(|id| !known.iter().any(|f| f.id == *id)).collect();
        if !unknown.is_empty() {
            return refuse(format!(
                "not recorded findings: {}. Record them with FindingsWrite first, or use the ids FindingsRead lists",
                unknown.join(", ")
            ));
        }
        // The same steps in the same order: already recorded.
        let ids: Vec<&str> = steps.iter().map(|s| s.finding.as_str()).collect();
        let dir = chains_path().parent().map(|p| p.to_path_buf()).unwrap_or_default();
        if let Some(same) = read_chains_in(&dir).iter().find(|c| c.steps.iter().map(|s| s.finding.as_str()).eq(ids.iter().copied())) {
            return ToolResult { name: "ChainsWrite".into(), ok: true, data: serde_json::json!({ "id": same.id, "note": "already recorded" }) };
        }
        let ts = now_rfc3339();
        let chain = Chain {
            id: short_id(&ts, &title),
            ts,
            title: title.chars().take(200).collect(),
            severity,
            confidence: confidence_of(a.confidence.as_ref()),
            story: story.chars().take(4000).collect(),
            impact: a.impact.map(|i| i.trim().chars().take(2000).collect::<String>()).filter(|i| !i.is_empty()),
            steps,
            run: self.run.clone(),
        };
        let line = match serde_json::to_string(&chain) {
            Ok(l) => l,
            Err(e) => return refuse(format!("serialize: {e}")),
        };
        if let Err(e) = append_line(&chains_path(), &line) {
            return refuse(format!("write {CHAINS_FILE}: {e}"));
        }
        ToolResult { name: "ChainsWrite".into(), ok: true, data: serde_json::json!({ "id": chain.id, "path": CHAINS_FILE }) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn a_chain_joins_recorded_findings_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = Arc::new(dir.path().to_path_buf());
        cn_core::tool_cwd::scoped(path, async {
            let fw = crate::findings::FindingsWrite::new();
            let a = fw.run(serde_json::json!({"severity": "high", "category": "secret", "title": "Admin secret in /source",
                                              "evidence": "ADMIN_SECRET='supersecret123'", "proof_quote": "ADMIN_SECRET='supersecret123'"})).await;
            let b = fw.run(serde_json::json!({"severity": "critical", "category": "rce", "title": "Command injection in /ping",
                                              "evidence": "uid=0(root)", "proof_quote": "uid=0(root) gid=0(root)"})).await;
            let (a, b) = (a.data["id"].as_str().unwrap().to_string(), b.data["id"].as_str().unwrap().to_string());
            let w = ChainsWrite::for_run(Some("run-1".into()));
            let base = serde_json::json!({"title": "Secret → admin → RCE", "severity": "critical", "confidence": "90%",
                                          "story": "The leaked secret opens /admin, whose ping runs commands."});

            let mut one = base.clone();
            one["steps"] = serde_json::json!([{"finding": a}]);
            assert!(!w.run(one).await.ok, "one step is not a chain");
            let mut ghost = base.clone();
            ghost["steps"] = serde_json::json!([{"finding": a}, {"finding": "deadbeef"}]);
            let r = w.run(ghost).await;
            assert!(!r.ok && r.data["error"].as_str().unwrap().contains("deadbeef"));

            let mut good = base.clone();
            good["steps"] = serde_json::json!([{"finding": a, "note": "read /source"}, format!("#{b}")]);
            let r = w.run(good.clone()).await;
            assert!(r.ok, "{:?}", r.data);
            let again = w.run(good).await;
            assert_eq!(again.data["note"], "already recorded");

            let chains = read_chains_in(dir.path());
            assert_eq!(chains.len(), 1);
            assert_eq!((chains[0].confidence, chains[0].steps.len(), chains[0].run.as_deref()), (90, 2, Some("run-1")));
            assert_eq!(chains[0].steps[1].finding, b, "a bare \"#id\" is a step");
        })
        .await;
    }

    #[test]
    fn confidence_reads_numbers_and_words() {
        assert_eq!(confidence_of(Some(&serde_json::json!(0.8))), 80);
        assert_eq!(confidence_of(Some(&serde_json::json!(140))), 100);
        assert_eq!(confidence_of(Some(&serde_json::json!("high"))), 85);
        assert_eq!(confidence_of(None), 50);
        let as_text = serde_json::json!("[{\"finding\":\"a\"},{\"finding\":\"b\"}]");
        assert_eq!(steps_of(Some(&as_text)).len(), 2);
    }
}

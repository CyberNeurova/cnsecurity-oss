//! Domain profile system.
//!
//! A `DomainProfile` is loaded from a TOML file in the `profiles/` directory.
//! It carries metadata, model overrides, and file-name conventions for one
//! security domain. Prompt templates are handled by `cn_security::SecurityProfile`.

use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;

use crate::classifier::DomainLabel;

// ---------------------------------------------------------------------------
// TOML file shape — parsed for forward compatibility; not all fields are used.
// ---------------------------------------------------------------------------

#[allow(dead_code)]
#[derive(Deserialize, Default)]
struct TomlMeta {
    name: String,
    display_name: String,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    phases: Vec<String>,
}

#[allow(dead_code)]
#[derive(Deserialize, Default)]
struct TomlPlanner {
    model_override: Option<String>,
    #[serde(default)]
    prompt: String,
}

#[allow(dead_code)]
#[derive(Deserialize, Default)]
struct TomlWorker {
    model_override: Option<String>,
    #[serde(default)]
    preamble: String,
    #[serde(default)]
    findings_schema: String,
    #[serde(default = "default_findings_file")]
    findings_file: String,
}

#[allow(dead_code)]
#[derive(Deserialize, Default)]
struct TomlReporter {
    #[serde(default)]
    prompt: String,
    #[serde(default = "default_report_file")]
    report_file: String,
}

#[derive(Deserialize, Default)]
struct TomlProfile {
    #[serde(default)]
    meta: TomlMeta,
    #[serde(default)]
    planner: TomlPlanner,
    #[serde(default)]
    worker: TomlWorker,
    #[serde(default)]
    reporter: TomlReporter,
}

fn default_findings_file() -> String { "findings.jsonl".into() }
fn default_report_file() -> String { "report.md".into() }

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// A loaded domain profile — metadata and file paths used for display, model
/// selection, and looking up findings/report files. Prompt templates are now
/// handled by `cn_security::SecurityProfile` (the mission harness).
#[derive(Clone, Debug)]
pub struct DomainProfile {
    pub name: String,
    pub display_name: String,
    /// Domain labels this profile handles (e.g. `["web"]`).
    pub domains: Vec<String>,

    pub planner_model_override: Option<String>,
    pub worker_model_override: Option<String>,
    pub findings_file: String,
    pub report_file: String,
}

impl DomainProfile {
    fn from_toml(raw: TomlProfile) -> Self {
        Self {
            name: raw.meta.name,
            display_name: raw.meta.display_name,
            domains: raw.meta.domains,
            planner_model_override: raw.planner.model_override,
            worker_model_override: raw.worker.model_override,
            findings_file: raw.worker.findings_file,
            report_file: raw.reporter.report_file,
        }
    }
}

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

/// Loaded set of domain profiles, keyed by profile name.
pub struct ProfileRegistry {
    profiles: HashMap<String, DomainProfile>,
}

const BUILT_IN: [&str; 4] = [
    include_str!("../profiles/code-analysis.toml"),
    include_str!("../profiles/networking.toml"),
    include_str!("../profiles/reverse-engineering.toml"),
    include_str!("../profiles/web-pentest.toml"),
];

#[cfg(test)]
mod built_in_tests {
    use super::*;

    #[test]
    fn the_app_has_its_profiles_without_a_folder() {
        let built_in = ProfileRegistry::load(Path::new("")).unwrap().names();
        let folder = ProfileRegistry::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("profiles")).unwrap().names();
        assert_eq!(built_in, folder);
        assert_eq!(built_in.len(), BUILT_IN.len());
    }
}

impl ProfileRegistry {
    /// Load all `*.toml` files from `profiles_dir`. Logs and skips bad files.
    /// An empty path means the profiles built into the app, so the executable
    /// alone works from any folder.
    pub fn load(profiles_dir: &Path) -> anyhow::Result<Self> {
        let mut profiles = HashMap::new();

        if profiles_dir.as_os_str().is_empty() {
            for src in BUILT_IN {
                let profile = DomainProfile::from_toml(toml::from_str(src)?);
                profiles.insert(profile.name.clone(), profile);
            }
            return Ok(Self { profiles });
        }

        if !profiles_dir.exists() {
            log::warn!(
                "[cn_web] profiles dir {:?} not found — no domain profiles loaded",
                profiles_dir
            );
            return Ok(Self { profiles });
        }

        for entry in std::fs::read_dir(profiles_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                continue;
            }
            let src = match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => {
                    log::warn!("[cn_web] skipping {:?}: {e}", path);
                    continue;
                }
            };
            let raw: TomlProfile = match toml::from_str(&src) {
                Ok(p) => p,
                Err(e) => {
                    log::warn!("[cn_web] skipping {:?}: parse error: {e}", path);
                    continue;
                }
            };
            let profile = DomainProfile::from_toml(raw);
            if profile.name.is_empty() {
                log::warn!("[cn_web] skipping {:?}: missing [meta] name", path);
                continue;
            }
            log::info!("[cn_web] loaded profile {:?}", profile.name);
            profiles.insert(profile.name.clone(), profile);
        }

        Ok(Self { profiles })
    }

    pub fn get(&self, name: &str) -> Option<&DomainProfile> {
        self.profiles.get(name)
    }

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = self.profiles.keys().cloned().collect();
        names.sort();
        names
    }

    /// Pick the first profile whose `domains` list contains any of the given labels.
    /// Preference order: web → network → binary → codebase.
    pub fn default_for_domains(&self, labels: &[DomainLabel]) -> Option<&DomainProfile> {
        // Try each label in preference order.
        let order = [
            DomainLabel::Web,
            DomainLabel::Network,
            DomainLabel::Binary,
            DomainLabel::Codebase,
        ];
        for preferred in &order {
            if !labels.contains(preferred) {
                continue;
            }
            let key = preferred.as_str();
            if let Some(p) = self.profiles.values().find(|p| p.domains.iter().any(|d| d == key)) {
                return Some(p);
            }
        }
        // Fallback: first profile alphabetically.
        self.profiles.values().next()
    }
}

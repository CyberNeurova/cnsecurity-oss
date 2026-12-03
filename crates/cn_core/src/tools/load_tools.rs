//! `LoadTools` — fetch a deferred tool family's schemas mid-run.
//!
//! The tool itself does nothing: the engine INTERCEPTS it (the way it intercepts
//! `TaskList` and `AskUser`) because the effect is on the next request's `tools`
//! array, which only the engine holds. This type exists so the capability appears
//! in the registry and its schema ships in the core set.
//!
//! See [`super::disclosure`] for what is deferred and why.

use super::{Tool, ToolResult};

pub struct LoadTools;

impl LoadTools {
    pub fn new() -> Self {
        Self
    }
}

impl Default for LoadTools {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl Tool for LoadTools {
    fn name(&self) -> &'static str {
        "LoadTools"
    }

    fn description(&self) -> &'static str {
        "Load a family of specialist tools you don't have yet, so you can call them. \
         Families: binary (decompile / strings / call graph / patch a native binary or \
         APK lib), mobile (Android device shell, screen mirror, APK manifest), agents \
         (sub-agents, workflows, monitors), browser-debug (network / console / storage in \
         the user's own browser, only while its extension is connected), app (show a \
         panel or file in the app), setup (install a missing CLI, save a skill). To load \
         an external MCP connector's tools, pass `mcp:<server>` (e.g. `mcp:rea`), or `mcp` \
         for every connected MCP server — the MCP connectors section lists the servers and \
         their tool counts. Call this the moment a task needs one — never tell the user \
         something is impossible because its tools aren't loaded."
    }

    fn args_hint(&self) -> &'static str {
        "{\"family\": \"binary\"}  |  {\"family\": \"mcp:rea\"}"
    }

    fn parameters(&self) -> serde_json::Value {
        // Intentionally NOT an enum: besides the static families above, `family`
        // also accepts dynamic `mcp:<server>` keys for user-configured MCP
        // connectors, which can't be enumerated at compile time. An unknown key is
        // handled gracefully by the engine (it names the valid options back).
        serde_json::json!({
            "type": "object",
            "properties": {
                "family": {
                    "type": "string",
                    "description": "Which family to load: a built-in family (binary, mobile, agents, browser-debug, app, setup) or an MCP connector as `mcp:<server>` (or `mcp` for all)."
                }
            },
            "required": ["family"],
            "additionalProperties": false
        })
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        // Only reached if something dispatches this straight to the registry
        // (a sub-agent path, or a test). The engine handles it before here; say
        // so plainly rather than silently reporting success for a load that did
        // not happen.
        let family = args.get("family").and_then(|v| v.as_str()).unwrap_or("");
        // A dynamic MCP family is valid but can only be resolved against the live
        // registry, which the engine holds — so (as with static families here) say
        // it's handled by the loop rather than falsely reporting "no such family".
        if super::disclosure::mcp_family_target(family).is_some() {
            return ToolResult {
                name: "LoadTools".into(),
                ok: false,
                data: serde_json::json!({
                    "error": "Tool loading is handled by the agent loop and is not \
                              available in this context. The MCP tools are still callable \
                              by name.",
                    "family": family,
                }),
            };
        }
        match super::disclosure::family(family) {
            Some(f) => ToolResult {
                name: "LoadTools".into(),
                ok: false,
                data: serde_json::json!({
                    "error": "Tool loading is handled by the agent loop and is not \
                              available in this context. The tools are still callable \
                              by name.",
                    "family": f.key,
                    "tools": f.tools,
                }),
            },
            None => ToolResult {
                name: "LoadTools".into(),
                ok: false,
                data: serde_json::json!({
                    "error": format!("There is no tool family named `{family}`."),
                    "families": super::disclosure::families()
                        .iter()
                        .map(|f| f.key)
                        .collect::<Vec<_>>(),
                }),
            },
        }
    }
}

//! Progressive tool disclosure — a small core of tools is always visible, the
//! specialist families are fetched when the work turns out to need them.
//!
//! ## Why
//!
//! The `tools` array is re-sent on EVERY iteration of the agent loop, so its cost
//! is not paid once per run — it is paid per turn, per run, and it is subtracted
//! from the window before the user has said anything. Measured across all 37
//! FullAgent tools: **6,371 tokens**, of which the binary-RE family alone is
//! 1,245 and the mobile family 339. A conversation about a React app pays for
//! Ghidra, `adb`, `scrcpy` and a binary patcher on every single turn.
//!
//! Splitting it: **2,842 tokens of core, 3,504 tokens of specialists**. The
//! specialists are the majority of the cost and are used by a minority of runs.
//!
//! ## The safety property that makes this cheap
//!
//! **The registry is never trimmed — only the SCHEMAS are.** Dispatch looks a
//! tool up in the full registry by name, so a deferred tool is still runnable the
//! instant the model names it. That makes the failure mode of this whole feature
//! "the model called something it had not loaded", and the engine answers that by
//! loading the family and running the call. Nothing dead-ends, so disclosure is a
//! token optimisation rather than a capability boundary.
//!
//! This is deliberately the opposite trade-off from [`super::agent_loop::
//! fit_registry_to_window`], which drops tools outright. That is an emergency for
//! a window too small to hold the core at all; this is the everyday case.

use super::Tool;

/// A named group of related tools, fetched together.
///
/// Grouped by the JOB, not by implementation: a model that needs `GhidraDecompile`
/// almost always needs `Recon` and `FunctionTable` in the same breath, and paying
/// one round trip for the set beats three for the pieces.
pub struct ToolFamily {
    /// Key the model passes to `LoadTools`.
    pub key: &'static str,
    /// One line of when-to-use, shown in the prompt catalog.
    pub when: &'static str,
    /// The tools this family carries.
    pub tools: &'static [&'static str],
}

/// Always sent. The tools a run reaches for regardless of what it turns out to
/// be about: read, search, edit, run, plan, ask, the web, and the two ways of
/// showing a result.
///
/// Chosen so that an ordinary coding or research turn NEVER needs a disclosure
/// round trip — the point is to remove cost from the common path, and a core so
/// lean that every session has to load something back would just move the cost
/// and add a request.
pub const CORE_TOOLS: &[&str] = &[
    // Read / navigate
    "FileRead", "ListDir", "Glob", "Grep", "CodeMap", "FindRefs",
    // Write / run
    "FileWrite", "FileEdit", "ShellExec", "RunTests", "Diagnose",
    // Drive the run
    "TaskList", "AskUser", "UseSkill", "Wait",
    // The private problem-solving check: core, because the engine asks for it
    // at a failure or a stall, exactly when a LoadTools detour is least wanted.
    "Assess",
    // The user's own methods (how they like things done) — core so a matching
    // method is one call away, never hidden behind LoadTools.
    "Methods",
    // The app's own manual — core so "where is X in the app?" is one call away.
    "AppGuide",
    // Scheduled tasks. Core, not a family: deferred, the model never loaded it for
    // "every morning at 7:30, set that up" and built its own scheduler instead
    // (a Windows Task Scheduler entry; a hand-written schedules.json).
    "Schedules",
    // The user's other chats: core so "ask the chat where we decided X" is one
    // call, and the agent can offer it without first knowing to load it.
    "Chats",
    // Gathering co-workers: core for the same reason. The member tools exist only in
    // a team's runs, which have no `LoadTools`, so without this they'd have no schema.
    "Team", "TeamPlan", "TeamAgree", "TeamTask", "TeamFinish",
    // Per-project memory (added by the engine when there's a workdir, so it is
    // not in `registry_for_mode`). It was in NO list, so its schema was never
    // sent while the prompt told the model to use it (pitfalls 9 + 10).
    "Memory",
    // Reach off the machine
    "WebSearch", "WebFetch",
    // Isolated browser (kept core so it survives small-window trimming)
    "Browser",
    // Show a result
    "Chart", "Artifact",
];

/// The specialist families, deferred until asked for.
pub fn families() -> &'static [ToolFamily] {
    &[
        ToolFamily {
            key: "binary",
            when: "reverse-engineering a native binary, .so/.dll/.ko, or an APK's native libs (decompile, strings, call graph, patch)",
            tools: &[
                "BinaryInfo",
                "BinaryStrings",
                "GhidraDecompile",
                "DecompileFunction",
                "FunctionTable",
                "PatchBinary",
            ],
        },
        ToolFamily {
            key: "browser-debug",
            when: "debugging a site in the user's real browser: its HTTP / WebSocket traffic, console errors, mocking or blocking requests, extra headers, storage, loaded scripts",
            tools: crate::browser_bridge_tools::BROWSER_DEBUG_TOOLS,
        },
        ToolFamily {
            key: "mobile",
            when: "working with a connected Android device or an APK (shell, screen mirror, manifest)",
            tools: &["AdbShell", "Scrcpy", "ApkAnalyze"],
        },
        ToolFamily {
            key: "agents",
            when: "fanning work out to sub-agents, running a multi-step workflow, or watching something over time",
            tools: &["SpawnAgents", "AgentSwarm", "Workflow"],
        },
        ToolFamily {
            key: "visualize",
            when: "showing the user a structure or an inventory: how parts connect (a map of services, modules, hosts, devices or relations) or a long sortable list",
            tools: crate::tools::visualize::VIEW_TOOLS,
        },
        ToolFamily {
            key: "app",
            when: "putting something in front of the user inside the app (a panel, a file, a view)",
            tools: &["AppPanel", "ShowInApp"],
        },
        ToolFamily {
            key: "settings",
            when: "turning an app switch on/off for the user, with their OK (real-browser control, Remote control, notifications, a connector)",
            tools: &["AppSettings"],
        },
        ToolFamily {
            key: "workspace",
            when: "the user needs a working folder and doesn't know the path (find candidates, then save the one they pick)",
            tools: &["FindFolders", "SetWorkdir"],
        },
        ToolFamily {
            key: "servers",
            when: "running a dev server or web app so it keeps serving: start, stop, read its logs, open it",
            tools: &["DevServer"],
        },
        ToolFamily {
            key: "setup",
            when: "finding or installing a program on this computer, or saving a repeatable procedure as a skill",
            tools: &["EnsureTool", "SaveSkill"],
        },
    ]
}

/// The family a tool belongs to, or `None` if it is core (or unknown).
pub fn family_of(tool: &str) -> Option<&'static ToolFamily> {
    families().iter().find(|f| f.tools.contains(&tool))
}

// ── Dynamic MCP families ─────────────────────────────────────────────────────
// MCP tools are user-configured and discovered at runtime, so they can't live in
// the static `families()` above. But they MUST be disclosed the same way: a big
// connector (REA ships ~130 tools) would otherwise dump every schema into the
// prompt every turn and blow the 9,000-token cap. So each MCP SERVER is its own
// dynamic family, keyed `mcp:<server>` (or `mcp` for all), loaded on demand.

/// The server segment of an `mcp__server__tool` name (`mcp__rea__x` → `rea`).
pub fn mcp_server_of(tool: &str) -> Option<&str> {
    tool.strip_prefix("mcp__")?.split("__").next().filter(|s| !s.is_empty())
}

/// Parse an MCP family key: `Some(None)` = all MCP tools (`"mcp"`),
/// `Some(Some(server))` = one server (`"mcp:rea"` / `"mcp__rea"`), `None` = not an
/// MCP key (fall through to the static families).
pub fn mcp_family_target(key: &str) -> Option<Option<String>> {
    let k = key.trim();
    if k.eq_ignore_ascii_case("mcp") {
        return Some(None);
    }
    let rest = k.strip_prefix("mcp:").or_else(|| k.strip_prefix("mcp__"))?;
    let server = rest.trim().trim_end_matches("__").trim();
    (!server.is_empty()).then(|| Some(server.to_string()))
}

/// MCP tool names in the registry, optionally filtered to one server.
pub fn mcp_tool_names<'a>(
    registry: &'a [Box<dyn Tool>],
    server: Option<&str>,
) -> Vec<&'a str> {
    registry
        .iter()
        .map(|t| t.name())
        .filter(|n| n.starts_with("mcp__"))
        .filter(|n| server.map_or(true, |s| mcp_server_of(n) == Some(s)))
        .collect()
}

/// The distinct MCP server names currently connected, in first-seen order.
pub fn mcp_servers(registry: &[Box<dyn Tool>]) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    for t in registry.iter() {
        if let Some(s) = mcp_server_of(t.name()) {
            if !seen.iter().any(|x| x == s) {
                seen.push(s.to_string());
            }
        }
    }
    seen
}

/// Look a family up by key, case-insensitively — the model types this.
pub fn family(key: &str) -> Option<&'static ToolFamily> {
    families().iter().find(|f| f.key.eq_ignore_ascii_case(key.trim()))
}

/// Whether `tool` is sent in the opening `tools` array.
///
/// `LoadTools` itself is core by definition: it is how everything else is
/// reached, and a model that cannot see it cannot ask for anything.
pub fn is_core(tool: &str) -> bool {
    tool == "LoadTools" || CORE_TOOLS.contains(&tool) || is_core_browser_tool(tool)
}

/// The user's OWN browser (the extension, `mcp__browser__*`). Core whenever it is
/// in the registry, which is only while a browser is connected and Browser
/// control is on. Deferring it hid it completely: MCP families aren't named in
/// the catalog, and the catalog's "browser" family is the embedded one, so models
/// fell back to the shell instead of the browser the user asked them to drive.
pub fn is_real_browser_tool(tool: &str) -> bool {
    tool.starts_with("mcp__browser__")
}

fn is_core_browser_tool(tool: &str) -> bool {
    // The debugging set is the `browser-debug` family: ~1K tokens of schemas a
    // browsing run never needs.
    is_real_browser_tool(tool) && !crate::browser_bridge_tools::BROWSER_DEBUG_TOOLS.contains(&tool)
}

/// The opening `tools` array: core only.
pub fn core_specs(registry: &[Box<dyn Tool>]) -> Vec<crate::auth::inference::Tool> {
    let core: Vec<&Box<dyn Tool>> = registry.iter().filter(|t| is_core(t.name())).collect();
    specs_for(&core)
}

/// Schemas for an explicit set of tools, in registry order.
pub fn specs_for_names(
    registry: &[Box<dyn Tool>],
    names: &[&str],
) -> Vec<crate::auth::inference::Tool> {
    let picked: Vec<&Box<dyn Tool>> =
        registry.iter().filter(|t| names.contains(&t.name())).collect();
    specs_for(&picked)
}

fn specs_for(tools: &[&Box<dyn Tool>]) -> Vec<crate::auth::inference::Tool> {
    tools
        .iter()
        .map(|t| crate::auth::inference::Tool {
            kind: "function".to_string(),
            function: crate::auth::inference::ToolFunction {
                name: t.name().to_string(),
                description: Some(t.description().to_string()),
                parameters: super::with_step_label(t.name(), t.parameters()),
            },
        })
        .collect()
}

/// Add `specs` to `have`, skipping any already present. Returns the names newly
/// added, so the caller can tell the model what it just gained (and say nothing
/// when it asked for something it already had).
pub fn merge_specs(
    have: &mut Vec<crate::auth::inference::Tool>,
    specs: Vec<crate::auth::inference::Tool>,
) -> Vec<String> {
    let mut added = Vec::new();
    for s in specs {
        if have.iter().any(|t| t.function.name == s.function.name) {
            continue;
        }
        added.push(s.function.name.clone());
        have.push(s);
    }
    added
}

/// The catalog block for the system prompt: what exists beyond the core, and how
/// to get it.
///
/// Deliberately names every deferred TOOL, not just the family. The names are
/// what a model pattern-matches against when it is deciding whether it can do
/// something at all — a family called "binary" does not tell it that a decompiler
/// is available, and a model that concludes it cannot decompile will say so
/// instead of asking. Names are cheap (~1 token each); the schemas are what cost.
/// The deferred-families catalog for THIS run: only families with a tool in
/// `registry`, naming only those tools. A bot scoped to a few tools used to be
/// told about Ghidra, adb and the rest (pitfall #10).
pub fn catalog_block(registry: &[Box<dyn Tool>]) -> String {
    let present = |t: &str| registry.iter().any(|r| r.name() == t);
    let listed: Vec<(&ToolFamily, Vec<&str>)> = families()
        .iter()
        .map(|f| (f, f.tools.iter().copied().filter(|t| present(t)).collect::<Vec<&str>>()))
        .filter(|(_, tools)| !tools.is_empty())
        .collect();
    if listed.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "\n\n## MORE TOOLS (available, not yet loaded)\n\
         \n\
         The tools above are the ones you have loaded. These ALSO exist \u{2014} call \
         `LoadTools {family: \"<key>\"}` to get their full schemas, then use them:\n",
    );
    for (f, tools) in &listed {
        out.push_str(&format!("- `{}` \u{2014} {}: {}\n", f.key, f.when, tools.join(", ")));
    }
    out.push_str(
        "\nLoad a family the moment the task turns out to need it \u{2014} do not tell \
         the user something is impossible because its tools are not loaded yet. If you \
         call one of the tools above without loading it first, it still runs and its \
         family is loaded for you; loading first is better only because you get the \
         argument schema before you guess at it.\n",
    );
    out
}

/// An MCP connector with more tools than this is never auto-loaded by a cold
/// call: its schemas would flood every later request (REA ships ~130, and a run
/// that auto-loaded it got nothing but empty replies from the server). The model
/// is told it can `LoadTools` the family explicitly instead. Same bound the
/// prompt's MCP catalog uses for full-detail vs compact connectors.
pub const MCP_AUTOLOAD_MAX: usize = 15;

/// Whether `name` is a tool in THIS run's registry.
fn in_registry(registry: &[Box<dyn Tool>], name: &str) -> bool {
    registry.iter().any(|t| t.name() == name)
}

/// The family's tools that exist in THIS run, in the family's order.
fn present_tools(registry: &[Box<dyn Tool>], f: &ToolFamily) -> Vec<&'static str> {
    f.tools.iter().copied().filter(|t| in_registry(registry, t)).collect()
}

/// The family keys that can actually load something in THIS run: static
/// families with at least one tool present, plus `mcp:<server>` per connected
/// MCP server. Listing a family with no tools invited a load that loaded
/// nothing (observed: `browser-debug` with no extension connected).
pub fn available_family_keys(registry: &[Box<dyn Tool>]) -> Vec<String> {
    let mut keys: Vec<String> = families()
        .iter()
        .filter(|f| !present_tools(registry, f).is_empty())
        .map(|f| f.key.to_string())
        .collect();
    keys.extend(mcp_servers(registry).into_iter().map(|s| format!("mcp:{s}")));
    keys
}

/// Whether the user's own browser (the extension's `mcp__browser__*` tools) is
/// in this run at all.
fn real_browser_connected(registry: &[Box<dyn Tool>]) -> bool {
    registry.iter().any(|t| is_real_browser_tool(t.name()))
}

const NO_EXTENSION: &str = "No browser extension is connected, so there are no tools for \
     the user's own browser in this run; the built-in `Browser` tool is always available.";

fn load_failed(error: String, registry: &[Box<dyn Tool>]) -> crate::tools::ToolResult {
    crate::tools::ToolResult {
        name: "LoadTools".into(),
        ok: false,
        data: serde_json::json!({
            "error": error,
            "loaded": [],
            "families": available_family_keys(registry),
        }),
    }
}

/// Handle a `LoadTools` call: add the family's schemas to `have` and describe
/// what happened.
///
/// Lives here rather than inline in the agent loop so it can be tested without
/// standing up a run — `run_headless` does an auth pre-flight before it reaches
/// any of this, so an engine-level test of the same behaviour can only run on a
/// signed-in machine. The loop keeps the part only it can do (owning the array);
/// the decision is here.
///
/// Only tools present in THIS run are ever reported as loaded: a family whose
/// tools are all absent (`browser-debug` without a connected extension) is an
/// `ok:false`, never an `ok:true` naming tools the model then calls and finds
/// missing.
pub fn handle_load_request(
    registry: &[Box<dyn Tool>],
    have: &mut Vec<crate::auth::inference::Tool>,
    key: &str,
) -> crate::tools::ToolResult {
    // A dynamic MCP family (`mcp` / `mcp:<server>`): load that connector's tool
    // schemas on demand, the same way a static family is loaded.
    if let Some(server) = mcp_family_target(key) {
        let names = mcp_tool_names(registry, server.as_deref());
        if names.is_empty() {
            let why = if server.as_deref() == Some("browser") {
                NO_EXTENSION.to_string()
            } else {
                format!("Connected MCP servers: {:?}.", mcp_servers(registry))
            };
            return load_failed(format!("No MCP tools match `{key}` in this run. {why}"), registry);
        }
        let added = merge_specs(have, specs_for_names(registry, &names));
        return crate::tools::ToolResult {
            name: "LoadTools".into(),
            ok: true,
            data: serde_json::json!({
                "family": key,
                "loaded": names,
                "newly_added": added,
                "note": "These MCP tools are now callable and their argument schemas are in this request's tool list. Call them by their full `mcp__server__tool` name.",
            }),
        };
    }
    let Some(f) = family(key) else {
        let browserish = key.to_ascii_lowercase().contains("browser");
        let error = if browserish && !real_browser_connected(registry) {
            format!("There is no tool family named `{key}`. {NO_EXTENSION}")
        } else if browserish {
            format!(
                "There is no tool family named `{key}`. The user's own browser tools \
                 (`mcp__browser__*`) are already loaded; call them directly."
            )
        } else {
            format!("There is no tool family named `{key}`.")
        };
        return load_failed(error, registry);
    };
    let present = present_tools(registry, f);
    if present.is_empty() {
        let why = if f.tools.iter().all(|t| is_real_browser_tool(t)) {
            NO_EXTENSION
        } else {
            "this run was set up without them."
        };
        return load_failed(
            format!(
                "Nothing was loaded: none of the `{}` family's tools are available in this run \u{2014} {why}",
                f.key
            ),
            registry,
        );
    }
    let added = merge_specs(have, specs_for_names(registry, &present));
    crate::tools::ToolResult {
        name: "LoadTools".into(),
        ok: true,
        data: serde_json::json!({
            "family": f.key,
            "loaded": present,
            // Distinguish "you just gained these" from "you already had them", so
            // a model that loads twice gets a clear answer rather than a silent
            // repeat that looks like the call did nothing.
            "newly_added": added,
            "note": "These tools are now callable, and their argument schemas are in this request's tool list.",
        }),
    }
}

/// The model called `tool` without loading it first. Load its STATIC family so
/// the NEXT turn carries the schema, and report which family (for the log).
///
/// Returns `None` when there is nothing to do — the tool is core, already
/// loaded, not in this run's registry, or an MCP connector tool. MCP connectors
/// are handled AFTER the call by [`autoload_after_result`], because whether to
/// load one depends on how the call went (a failed cold call must not drag a
/// whole connector in). The call itself is NOT blocked either way: the registry
/// is whole, so it dispatches regardless, which is what keeps disclosure from
/// being a capability boundary.
pub fn autoload_for_call(
    registry: &[Box<dyn Tool>],
    have: &mut Vec<crate::auth::inference::Tool>,
    tool: &str,
) -> Option<String> {
    if have.iter().any(|t| t.function.name == tool) || !in_registry(registry, tool) {
        return None;
    }
    // Static families only: the `browser-debug` tools are `mcp__browser__*` names
    // but belong to a static family.
    let f = family_of(tool)?;
    merge_specs(have, specs_for_names(registry, &present_tools(registry, f)));
    Some(f.key.to_string())
}

/// After a cold call to an MCP connector tool (`was_loaded == false`: its schema
/// was not sent when it was called), decide whether to load the connector's
/// family for the next turn:
///
/// - the call FAILED → load nothing (bad args or a broken tool is no evidence
///   the connector is what the run needs);
/// - the connector has more than [`MCP_AUTOLOAD_MAX`] tools → load nothing and
///   add a `loadtools_note` to `result` saying it can be loaded explicitly;
/// - otherwise → load the whole (small) connector, as before.
///
/// Returns the family key loaded, for the log. Call it with the dispatched
/// result BEFORE that result goes into history.
pub fn autoload_after_result(
    registry: &[Box<dyn Tool>],
    have: &mut Vec<crate::auth::inference::Tool>,
    tool: &str,
    was_loaded: bool,
    result: &mut crate::tools::ToolResult,
) -> Option<String> {
    if was_loaded || !tool.starts_with("mcp__") || family_of(tool).is_some() {
        return None;
    }
    if !result.ok || !in_registry(registry, tool) {
        return None;
    }
    let server = mcp_server_of(tool)?;
    let names = mcp_tool_names(registry, Some(server));
    if names.is_empty() {
        return None;
    }
    let key = format!("mcp:{server}");
    if names.len() > MCP_AUTOLOAD_MAX {
        let note = format!(
            "The `{key}` connector has {} tools, too many to load automatically. Keep \
             calling its tools by name; if you really need all their schemas, call \
             `LoadTools {{family: \"{key}\"}}`.",
            names.len()
        );
        if let Some(obj) = result.data.as_object_mut() {
            obj.insert("loadtools_note".into(), serde_json::Value::String(note));
        } else {
            let original = std::mem::take(&mut result.data);
            result.data = serde_json::json!({ "result": original, "loadtools_note": note });
        }
        return None;
    }
    merge_specs(have, specs_for_names(registry, &names));
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{agent_loop::registry_for_mode, tools_for_registry, ToolMode};

    fn registry() -> Vec<Box<dyn Tool>> {
        // Building the FullAgent registry constructs HTTP clients, which need a
        // rustls provider installed even though no test here makes a request.
        crate::test_support::ensure_crypto_provider();
        // As the engine builds it for a run WITH a workdir: the static registry
        // plus Memory (per-project, so pushed by the engine, not the registry).
        let mut reg = registry_for_mode(ToolMode::FullAgent);
        reg.push(Box::new(crate::tools::memory_tool::MemoryTool::new(Some(std::env::temp_dir()))));
        // …and a connected browser (the real-browser tools exist only then).
        reg.extend(crate::browser_bridge_tools::native_browser_tools_at(true, true));
        reg
    }

    /// Every name in this file must be a tool that really exists.
    ///
    /// A typo here is silent and expensive: the family loads fewer tools than it
    /// claims, and the model is told a capability exists that it can never get.
    #[test]
    fn every_named_tool_exists() {
        let reg = registry();
        let real: Vec<&str> = reg.iter().map(|t| t.name()).collect();
        for name in CORE_TOOLS {
            assert!(real.contains(name), "core tool `{name}` is not in the registry");
        }
        for f in families() {
            for name in f.tools {
                assert!(real.contains(name), "`{name}` in family `{}` is not in the registry", f.key);
            }
        }
    }

    /// Every tool is either core or in exactly one family — nothing orphaned.
    ///
    /// This is the test that matters when someone adds a tool later. An orphan is
    /// worse than either outcome on its own: its schema is never sent (so the
    /// model cannot call it correctly) AND it is absent from the catalog (so the
    /// model is never told it exists). It would simply vanish, with nothing
    /// failing anywhere.
    #[test]
    fn every_tool_sends_a_real_argument_schema() {
        let empty: Vec<&str> = registry()
            .iter()
            .filter(|t| t.args_hint().trim() != "{}")
            .filter(|t| {
                t.parameters()
                    .get("properties")
                    .and_then(|p| p.as_object())
                    .is_none_or(|p| p.is_empty())
            })
            .map(|t| t.name())
            .collect();
        assert!(empty.is_empty(), "tools sending an empty argument schema: {empty:?}");
    }

    /// Every argument each tool ACCEPTS (its serde `*Args` struct fields, or the
    /// keys `run`/the engine intercept reads by hand), per tool. Nested keys of
    /// an array-of-objects arg are written `arg[].key`. Serde aliases are left
    /// out — they are alternates, not extra arguments.
    ///
    /// THE BUG CLASS: a tool that doesn't override `parameters()` gets a schema
    /// DERIVED from its `args_hint()` example — only the hint's keys, with
    /// `additionalProperties:false` (and nested objects closed too). An optional
    /// `#[serde(default)]` field missing from the hint is therefore invisible to
    /// the model and, under the server's grammar-constrained tool-call decoding,
    /// impossible to send — nothing fails, the feature just can't be reached.
    /// Found live: FileWrite `overwrite`/`append`, Grep/Glob depth + skip-list
    /// overrides, PatchBinary `{offset,bytes}`/`all`, Monitor `config`, Browser
    /// `index`, the `mcp__browser__*` `tabId`/`browser`, and Memory (a two-shape
    /// hint ⇒ an empty schema). When you add a tool or an argument, add it HERE;
    /// `every_accepted_arg_is_in_the_schema` fails for any tool missing from
    /// this table.
    const ACCEPTED_ARGS: &[(&str, &[&str])] = &[
        // ChatOnly
        ("WebSearch", &["query", "limit"]),
        ("WebFetch", &["url", "offset"]),
        ("Chart", &["kind", "title", "x_label", "y_label", "data"]),
        ("Artifact", &["title", "html"]),
        ("Diagram", &["title", "layout", "view_id", "mode", "nodes", "nodes[].id", "nodes[].label", "nodes[].kind", "nodes[].group", "nodes[].note", "nodes[].status", "nodes[].size", "nodes[].ref", "edges", "edges[].from", "edges[].to", "edges[].label", "edges[].style", "edges[].value", "groups", "groups[].id", "groups[].label", "groups[].parent"]),
        ("Table", &["title", "view_id", "mode", "columns", "columns[].key", "columns[].label", "columns[].type", "rows"]),
        ("DevServer", &["action", "name", "command", "port", "folder", "lines"]),
        ("AskUser", &["question", "options", "options[].label", "options[].description", "multi_select", "questions", "questions[].header", "questions[].question", "questions[].options", "questions[].multi_select"]),
        ("Methods", &["action", "query", "name", "category", "title", "when", "body", "tags"]),
        ("AppGuide", &["topic"]),
        ("AppSettings", &["action", "setting", "value"]),
        ("Schedules", &["action", "id", "name", "prompt", "schedule", "surface", "workdir"]),
        ("Chats", &["action", "chat", "message"]),
        ("Team", &["name", "members", "goal"]),
        ("TeamPlan", &["goal", "done_means", "assignments", "assignments[].who", "assignments[].title", "assignments[].detail"]),
        ("TeamAgree", &["accept", "note"]),
        ("TeamTask", &["status", "note"]),
        ("TeamFinish", &["checks", "checks[].criterion", "checks[].met", "checks[].evidence", "reopen", "reopen[].assignment", "reopen[].why", "summary"]),
        // FullAgent
        ("FileRead", &["path", "offset", "limit", "max_bytes"]),
        ("ListDir", &["path", "max_entries", "include_hidden"]),
        ("Glob", &["patterns", "root", "max_matches", "include_skipped", "max_depth"]),
        ("Grep", &["pattern", "root", "glob", "max_matches", "max_per_file", "include_skipped", "max_depth"]),
        ("CodeMap", &["path"]),
        ("FileWrite", &["path", "content", "create_dirs", "overwrite", "append"]),
        ("FileEdit", &["path", "old_string", "new_string", "replace_all", "start_line", "end_line"]),
        ("ShellExec", &["command", "cwd", "timeout_seconds", "sandbox", "allow_network", "background", "restart_on_failure", "stall_secs"]),
        ("AdbShell", &["command", "serial", "timeout_seconds"]),
        ("Scrcpy", &["serial", "max_size", "max_fps", "bit_rate_mbps", "read_only"]),
        ("ApkAnalyze", &["path"]),
        ("BinaryInfo", &["path"]),
        ("BinaryStrings", &["path", "min_len", "limit", "filter"]),
        ("GhidraDecompile", &["binary", "name_contains", "out_dir"]),
        ("PatchBinary", &[
            "binary", "patches", "out",
            "patches[].offset", "patches[].bytes", "patches[].find", "patches[].replace", "patches[].all",
        ]),
        ("FunctionTable", &["path", "sort_by", "limit"]),
        ("DecompileFunction", &["path", "function"]),
        ("FindRefs", &["path", "target", "limit"]),
        ("Diagnose", &["also"]),
        ("EnsureTool", &["tool", "install"]),
        ("UseSkill", &["skill"]),
        ("SaveSkill", &["name", "when", "body"]),
        ("SpawnAgents", &["tasks", "background", "tasks[].label", "tasks[].prompt"]),
        ("AgentSwarm", &[
            "description", "prompt_template", "items", "subagent_type", "model", "resume_agent_ids", "background",
        ]),
        ("Workflow", &["name", "goal", "stages", "stages[].name", "stages[].kind", "stages[].tasks", "stages[].prompt"]),
        ("TaskList", &["action", "tasks", "index", "reason", "who"]),
        ("Assess", &["doing", "understood", "gap", "blockers", "blockers[].what", "blockers[].affects_task", "blockers[].route", "blockers[].how", "next"]),
        ("Wait", &["seconds", "reason"]),
        ("FindFolders", &["query", "limit"]),
        ("SetWorkdir", &["path"]),
        ("LoadTools", &["family"]),
        ("ShowInApp", &["path", "reason"]),
        ("AppPanel", &["panel", "close"]),
        ("RunTests", &["cwd", "framework", "extra_args", "timeout_seconds"]),
        ("Browser", &["action", "url", "selector", "text", "index", "path", "filter", "method", "headers", "body", "account", "secret"]),
        // Pushed by the engine when there is a workdir (not in the static registry).
        ("Memory", &["action", "name", "description", "type", "body", "query"]),
        ("mcp__browser__browser_navigate", &["url", "tabId", "browser"]),
        ("mcp__browser__browser_read", &["mode", "selector", "offset", "limit", "tabId", "browser"]),
        ("mcp__browser__browser_click_at", &["x", "y", "expect", "tabId", "browser"]),
        ("mcp__browser__browser_batch", &["steps", "steps[].kind", "steps[].payload", "stopOnError", "gapMs", "tabId", "browser"]),
        ("mcp__browser__browser_click", &["ref", "selector", "text", "ariaLabel", "tabId", "browser"]),
        ("mcp__browser__browser_select", &["ref", "x", "y", "nodeId", "option", "tabId", "browser"]),
        ("mcp__browser__browser_type", &["ref", "x", "y", "text", "submit", "clearFirst", "tabId", "browser"]),
        ("mcp__browser__browser_scroll", &["direction", "amount", "tabId", "browser"]),
        ("mcp__browser__browser_screenshot", &["fullPage", "maxWidth", "tabId", "browser"]),
        ("mcp__browser__browser_tabs_list", &["browser"]),
        ("mcp__browser__browser_tabs_open", &["url", "browser"]),
        ("mcp__browser__browser_tabs_activate", &["tabId", "browser"]),
        ("mcp__browser__browser_tabs_close", &["tabId", "browser"]),
        ("mcp__browser__browser_evaluate", &["expression", "returnByValue", "tabId", "browser"]),
        ("mcp__browser__browser_cookies_get", &["urls", "namesOnly", "tabId", "browser"]),
        ("mcp__browser__browser_session_state", &["tabId", "browser"]),
        ("mcp__browser__browser_monitor", &["action", "site", "include", "durationMin", "kind", "sinceId", "statusIn", "host", "download", "browser"]),
        ("mcp__browser__browser_downloads_list", &["limit", "state", "browser"]),
        ("mcp__browser__browser_downloads_wait", &["downloadId", "browser"]),
        ("mcp__browser__browser_list", &[]),
        ("mcp__browser__browser_settings_get", &["browser"]),
        ("mcp__browser__browser_settings_set", &["advancedToolsEnabled", "allowEvaluate", "browser"]),
        ("mcp__browser__browser_network", &["action", "urlPattern", "method", "statusCode", "mimeType", "limit", "requestId", "includeBodies", "url", "headers", "body", "tabId", "browser"]),
        ("mcp__browser__browser_console", &["action", "level", "pattern", "limit", "tabId", "browser"]),
        ("mcp__browser__browser_ws", &["action", "requestId", "direction", "pattern", "limit", "tabId", "browser"]),
        ("mcp__browser__browser_intercept", &["action", "urlPatterns", "stages", "requestId", "url", "method", "headers", "headers[].name", "headers[].value", "postData", "reason", "responseCode", "responseHeaders", "body", "tabId", "browser"]),
        ("mcp__browser__browser_headers", &["action", "headers", "names", "tabId", "browser"]),
        ("mcp__browser__browser_storage", &["type", "keyPattern", "tabId", "browser"]),
        ("mcp__browser__browser_sources", &["action", "urlPattern", "includeAll", "limit", "scriptId", "url", "resolveSourceMap", "tabId", "browser"]),
    ];

    #[test]
    fn every_accepted_arg_is_in_the_schema() {
        crate::test_support::ensure_crypto_provider();
        let mut tools: Vec<Box<dyn Tool>> = registry_for_mode(ToolMode::FullAgent);
        tools.extend(registry_for_mode(ToolMode::ChatOnly));
        tools.push(Box::new(crate::tools::memory_tool::MemoryTool::new(None)));
        // The >= 1.1.4 set: a superset of the older ones (adds `ref`, settings, batch).
        tools.extend(crate::browser_bridge_tools::native_browser_tools_at(true, true));

        let mut problems = Vec::new();
        for t in &tools {
            let name = t.name();
            let Some((_, keys)) = ACCEPTED_ARGS.iter().find(|(n, _)| *n == name) else {
                problems.push(format!("`{name}` is not in ACCEPTED_ARGS — list the args it accepts"));
                continue;
            };
            let schema = t.parameters();
            for key in *keys {
                let found = match key.split_once("[].") {
                    None => schema["properties"].get(*key).is_some(),
                    Some((arr, sub)) => schema["properties"][arr]["items"]["properties"].get(sub).is_some(),
                };
                if !found {
                    problems.push(format!("`{name}` accepts `{key}` but its schema doesn't offer it (add it to args_hint)"));
                }
            }
        }
        assert!(problems.is_empty(), "unsendable arguments:\n{}", problems.join("\n"));
    }

    #[test]
    fn every_tool_is_placed_exactly_once() {
        for t in registry().iter() {
            let name = t.name();
            let in_families: Vec<&str> = families()
                .iter()
                .filter(|f| f.tools.contains(&name))
                .map(|f| f.key)
                .collect();
            let core = is_core(name);
            assert!(
                core || in_families.len() == 1,
                "`{name}` is neither core nor in a family — it would be unreachable \
                 AND unmentioned. Add it to CORE_TOOLS or to a family."
            );
            assert!(
                !(core && !in_families.is_empty()),
                "`{name}` is both core and in family `{}` — it would be sent twice",
                in_families.first().copied().unwrap_or("")
            );
            assert!(in_families.len() <= 1, "`{name}` is in several families: {in_families:?}");
        }
    }

    /// The point of the exercise: the opening array is much smaller than all of it.
    #[test]
    fn core_is_a_large_saving_over_the_whole_registry() {
        let reg = registry();
        let all = serde_json::to_string(&tools_for_registry(&reg)).unwrap().len();
        let core = serde_json::to_string(&core_specs(&reg)).unwrap().len();
        let catalog = catalog_block(&reg).len();
        assert!(
            core + catalog < all * 3 / 4,
            "core ({core}) + catalog ({catalog}) should be well under the full array ({all}); \
             if the core has grown this far, disclosure is no longer paying for itself"
        );
    }

    /// The catalog must NAME every deferred tool.
    ///
    /// Naming them is what stops a model concluding a job is impossible: it can
    /// see `GhidraDecompile` exists even though it has not been sent the schema.
    /// A family key alone does not carry that.
    #[test]
    fn catalog_names_every_deferred_tool() {
        let block = catalog_block(&registry());
        for f in families() {
            assert!(block.contains(f.key), "family `{}` missing from the catalog", f.key);
            for name in f.tools {
                assert!(block.contains(name), "`{name}` missing from the catalog");
            }
        }
    }

    /// `LoadTools` is core whatever else changes — it is how everything else is
    /// reached, so a model that cannot see it cannot ask for anything.
    #[test]
    fn load_tools_is_always_core() {
        assert!(is_core("LoadTools"));
        let reg = registry();
        assert!(core_specs(&reg).iter().any(|t| t.function.name == "LoadTools"));
    }

    /// Loading is idempotent, and says which tools are genuinely new.
    #[test]
    fn merging_a_family_twice_adds_it_once() {
        let reg = registry();
        let mut have = core_specs(&reg);
        let before = have.len();
        let bin = family("binary").unwrap();

        let added = merge_specs(&mut have, specs_for_names(&reg, bin.tools));
        assert_eq!(added.len(), bin.tools.len(), "first load adds the whole family");
        assert_eq!(have.len(), before + bin.tools.len());

        let again = merge_specs(&mut have, specs_for_names(&reg, bin.tools));
        assert!(again.is_empty(), "second load adds nothing");
        assert_eq!(have.len(), before + bin.tools.len(), "and does not duplicate");
    }

    // A minimal stub tool so MCP disclosure can be tested without a live server.
    struct MiniStub(&'static str);
    #[async_trait::async_trait]
    impl Tool for MiniStub {
        fn name(&self) -> &'static str { self.0 }
        fn description(&self) -> &'static str { "stub" }
        fn args_hint(&self) -> &'static str { "{}" }
        async fn run(&self, _a: serde_json::Value) -> crate::tools::ToolResult {
            crate::tools::ToolResult { name: self.0.into(), ok: true, data: serde_json::json!({}) }
        }
    }

    fn mcp_registry() -> Vec<Box<dyn Tool>> {
        // Two connectors: a big one ("rea") and a small one ("db").
        let mut reg: Vec<Box<dyn Tool>> = vec![
            Box::new(MiniStub("mcp__rea__analyze_binary")),
            Box::new(MiniStub("mcp__rea__decompile_function")),
            Box::new(MiniStub("mcp__rea__strings")),
            Box::new(MiniStub("mcp__db__query")),
        ];
        reg.push(Box::new(MiniStub("FileRead"))); // a non-MCP tool, must be ignored
        reg
    }

    #[test]
    fn mcp_keys_and_servers_parse() {
        assert_eq!(super::mcp_server_of("mcp__rea__analyze_binary"), Some("rea"));
        assert_eq!(super::mcp_server_of("FileRead"), None);
        assert_eq!(super::mcp_family_target("mcp"), Some(None));
        assert_eq!(super::mcp_family_target("mcp:rea"), Some(Some("rea".into())));
        assert_eq!(super::mcp_family_target("mcp__rea"), Some(Some("rea".into())));
        assert_eq!(super::mcp_family_target("binary"), None);
        let reg = mcp_registry();
        assert_eq!(super::mcp_servers(&reg), vec!["rea".to_string(), "db".to_string()]);
        assert_eq!(super::mcp_tool_names(&reg, Some("rea")).len(), 3);
        assert_eq!(super::mcp_tool_names(&reg, None).len(), 4);
    }

    #[test]
    fn loading_an_mcp_family_adds_only_that_servers_tools() {
        let reg = mcp_registry();
        let mut have: Vec<crate::auth::inference::Tool> = Vec::new();
        let out = handle_load_request(&reg, &mut have, "mcp:rea");
        assert!(out.ok, "{:?}", out.data);
        assert_eq!(out.data["family"], "mcp:rea");
        assert_eq!(have.len(), 3, "only rea's tools");
        assert!(have.iter().all(|t| t.function.name.starts_with("mcp__rea__")));
        // Unknown server → error that names the real servers.
        let bad = handle_load_request(&reg, &mut have, "mcp:nope");
        assert!(!bad.ok);
    }

    #[test]
    fn a_cold_mcp_call_loads_its_connector() {
        let reg = mcp_registry();
        let mut have: Vec<crate::auth::inference::Tool> = Vec::new();
        // Not before the call: whether to load depends on how it went.
        assert!(autoload_for_call(&reg, &mut have, "mcp__rea__strings").is_none());
        assert!(have.is_empty());
        let mut res = ok_result();
        let fam = autoload_after_result(&reg, &mut have, "mcp__rea__strings", false, &mut res)
            .expect("maps to mcp:rea");
        assert_eq!(fam, "mcp:rea");
        assert_eq!(have.len(), 3);
        assert!(res.data.get("loadtools_note").is_none(), "a small connector needs no note");
        // A call that was already loaded does nothing.
        assert!(autoload_after_result(&reg, &mut have, "mcp__rea__strings", true, &mut res).is_none());
    }

    fn ok_result() -> crate::tools::ToolResult {
        crate::tools::ToolResult { name: "x".into(), ok: true, data: serde_json::json!({"v": 1}) }
    }

    /// A connector bigger than the cap, like REA (~130 tools).
    fn big_mcp_registry() -> Vec<Box<dyn Tool>> {
        let names: Vec<&'static str> = (0..=MCP_AUTOLOAD_MAX)
            .map(|i| &*Box::leak(format!("mcp__rea__tool{i}").into_boxed_str()))
            .collect();
        let mut reg: Vec<Box<dyn Tool>> =
            names.into_iter().map(|n| Box::new(MiniStub(n)) as Box<dyn Tool>).collect();
        reg.push(Box::new(MiniStub("FileRead")));
        reg
    }

    /// A FAILED cold MCP call loads nothing (observed: a bad `list_browser_targets`
    /// call dragged all of REA in and every later request came back empty).
    #[test]
    fn a_failed_cold_mcp_call_loads_nothing() {
        let reg = mcp_registry();
        let mut have: Vec<crate::auth::inference::Tool> = Vec::new();
        let mut res = crate::tools::ToolResult {
            name: "mcp__db__query".into(),
            ok: false,
            data: serde_json::json!({"error": "bad args"}),
        };
        assert!(autoload_after_result(&reg, &mut have, "mcp__db__query", false, &mut res).is_none());
        assert!(have.is_empty());
        // A tool that is not in the registry at all loads nothing either.
        let mut ok = ok_result();
        assert!(autoload_after_result(&reg, &mut have, "mcp__db__nope", false, &mut ok).is_none());
        assert!(have.is_empty());
    }

    /// A connector above the cap is never auto-loaded; the result says how to
    /// load it explicitly instead.
    #[test]
    fn a_big_connector_is_not_auto_loaded() {
        let reg = big_mcp_registry();
        let mut have: Vec<crate::auth::inference::Tool> = Vec::new();
        let mut res = ok_result();
        assert!(autoload_after_result(&reg, &mut have, "mcp__rea__tool0", false, &mut res).is_none());
        assert!(have.is_empty());
        let note = res.data["loadtools_note"].as_str().expect("note added");
        assert!(note.contains("LoadTools") && note.contains("mcp:rea"), "{note}");
        assert_eq!(res.data["v"], 1, "the tool's own result is kept");
        // A non-object result is wrapped, not lost.
        let mut s = crate::tools::ToolResult { name: "x".into(), ok: true, data: serde_json::json!("text") };
        autoload_after_result(&reg, &mut have, "mcp__rea__tool1", false, &mut s);
        assert_eq!(s.data["result"], "text");
        assert!(s.data["loadtools_note"].is_string());
        // An explicit LoadTools still works.
        assert!(handle_load_request(&reg, &mut have, "mcp:rea").ok);
        assert_eq!(have.len(), MCP_AUTOLOAD_MAX + 1);
    }

    #[test]
    fn browser_families_without_an_extension_fail_honestly() {
        let reg = mcp_registry(); // rea + db connectors, no mcp__browser__*
        let mut have: Vec<crate::auth::inference::Tool> = Vec::new();

        let out = handle_load_request(&reg, &mut have, "browser");
        assert!(!out.ok);
        let err = out.data["error"].as_str().unwrap();
        assert!(err.contains("No browser extension is connected"), "{err}");
        assert!(err.contains("`Browser`"), "{err}");
        let listed: Vec<&str> =
            out.data["families"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert!(!listed.contains(&"browser-debug"), "{listed:?}");
        assert!(!listed.contains(&"binary"), "no binary tools in this registry: {listed:?}");
        assert!(listed.contains(&"mcp:rea") && listed.contains(&"mcp:db"), "{listed:?}");

        let dbg = handle_load_request(&reg, &mut have, "browser-debug");
        assert!(!dbg.ok, "{:?}", dbg.data);
        assert!(dbg.data["loaded"].as_array().unwrap().is_empty());
        assert!(dbg.data["error"].as_str().unwrap().contains("No browser extension"));
        assert!(have.is_empty(), "nothing may be added");

        let mcp = handle_load_request(&reg, &mut have, "mcp:browser");
        assert!(!mcp.ok);
        assert!(mcp.data["error"].as_str().unwrap().contains("No browser extension"));

        // A cold call to a browser tool that is not in the run loads nothing.
        assert!(autoload_for_call(&reg, &mut have, "mcp__browser__browser_monitor").is_none());
        assert!(have.is_empty());
    }

    /// A family with only SOME of its tools in the run reports only those.
    #[test]
    fn a_partial_family_reports_only_present_tools() {
        let reg: Vec<Box<dyn Tool>> = vec![
            Box::new(MiniStub("mcp__browser__browser_navigate")),
            Box::new(MiniStub("mcp__browser__browser_network")),
            Box::new(MiniStub("mcp__browser__browser_console")),
        ];
        let mut have: Vec<crate::auth::inference::Tool> = Vec::new();
        let out = handle_load_request(&reg, &mut have, "browser-debug");
        assert!(out.ok, "{:?}", out.data);
        let loaded: Vec<&str> =
            out.data["loaded"].as_array().unwrap().iter().filter_map(|v| v.as_str()).collect();
        assert_eq!(loaded, vec!["mcp__browser__browser_network", "mcp__browser__browser_console"]);
        assert_eq!(have.len(), 2);
        // With the extension connected, a "browser" guess points at what's loaded.
        let out = handle_load_request(&reg, &mut have, "browser");
        assert!(!out.ok);
        assert!(out.data["error"].as_str().unwrap().contains("already loaded"));
        // A cold debug-tool call loads its static family, not the whole connector.
        let mut fresh: Vec<crate::auth::inference::Tool> = Vec::new();
        assert_eq!(
            autoload_for_call(&reg, &mut fresh, "mcp__browser__browser_ws"),
            None,
            "not in the registry"
        );
        assert_eq!(
            autoload_for_call(&reg, &mut fresh, "mcp__browser__browser_network").as_deref(),
            Some("browser-debug")
        );
        assert_eq!(fresh.len(), 2);
    }

    /// A deferred tool resolves to its family, so the engine can auto-load when
    /// the model calls one without loading first.
    #[test]
    fn a_deferred_tool_resolves_to_its_family() {
        assert_eq!(family_of("GhidraDecompile").map(|f| f.key), Some("binary"));
        assert_eq!(family_of("Scrcpy").map(|f| f.key), Some("mobile"));
        assert!(family_of("FileRead").is_none(), "core tools belong to no family");
    }
    /// A load request adds the family and reports what is newly available.
    #[test]
    fn a_load_request_adds_the_family() {
        let reg = registry();
        let mut have = core_specs(&reg);
        let before = have.len();

        let out = handle_load_request(&reg, &mut have, "binary");
        assert!(out.ok, "{:?}", out.data);
        assert_eq!(out.data["family"], "binary");
        assert!(have.len() > before, "nothing was added");
        assert!(have.iter().any(|t| t.function.name == "GhidraDecompile"));
        let newly = out.data["newly_added"].as_array().unwrap().len();
        assert_eq!(newly, family("binary").unwrap().tools.len());

        // Loading again is honest about adding nothing, rather than looking like
        // a call that silently did nothing.
        let again = handle_load_request(&reg, &mut have, "binary");
        assert!(again.ok);
        assert!(again.data["newly_added"].as_array().unwrap().is_empty());
    }

    /// The key is what the model types, so it must survive the ways models type.
    #[test]
    fn a_load_request_is_forgiving_about_the_key() {
        let reg = registry();
        for key in ["binary", "BINARY", " binary "] {
            let mut have = core_specs(&reg);
            assert!(handle_load_request(&reg, &mut have, key).ok, "rejected `{key}`");
        }
    }

    /// An unknown family names the real ones instead of dead-ending.
    #[test]
    fn an_unknown_family_lists_the_real_ones() {
        let reg = registry();
        let mut have = core_specs(&reg);
        let out = handle_load_request(&reg, &mut have, "reversing");
        assert!(!out.ok);
        let listed = out.data["families"].as_array().unwrap();
        assert!(!listed.is_empty(), "the model is left with nowhere to go");
        assert_eq!(listed.len(), available_family_keys(&reg).len());
        assert!(listed.iter().any(|k| k == "binary"));
        assert_eq!(have.len(), core_specs(&reg).len(), "a bad key must not change the array");
    }

    /// Calling a deferred tool cold loads its family for the next turn.
    #[test]
    fn a_cold_call_loads_its_family() {
        let reg = registry();
        let mut have = core_specs(&reg);
        assert!(!have.iter().any(|t| t.function.name == "BinaryInfo"));

        let f = autoload_for_call(&reg, &mut have, "BinaryInfo").expect("should map to a family");
        assert_eq!(f, "binary");
        assert!(have.iter().any(|t| t.function.name == "BinaryInfo"));
        // The whole family arrives, not just the one tool: a run that reached for
        // BinaryInfo is about to reach for the rest.
        assert!(have.iter().any(|t| t.function.name == "GhidraDecompile"));

        // Nothing to do the second time, or for a core tool, or for a name that
        // is not ours (which is the unknown-tool path's business, not ours).
        assert!(autoload_for_call(&reg, &mut have, "BinaryInfo").is_none());
        assert!(autoload_for_call(&reg, &mut have, "FileRead").is_none());
        assert!(autoload_for_call(&reg, &mut have, "ReadCode").is_none());
    }
}

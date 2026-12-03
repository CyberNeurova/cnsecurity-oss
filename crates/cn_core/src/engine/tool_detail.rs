//! Render-ready tool-result detail for the UI.
//!
//! Extracted from `engine.rs` as it grew past 10K lines. This owns the
//! [`ToolDetail`] enum — the engine's structured, capped description of a
//! finished tool call carried on [`super::HeadlessEvent::ToolResult`] — and the
//! two functions that produce it: [`build_tool_detail`] (the UI-facing detail a
//! chip expands into: a diff, a file body, command output, a chart, a shared
//! image, …) and [`slim_browser_result_for_model`] (strips a screenshot's base64
//! out of the MODEL-facing result so a re-sent image doesn't dominate context).
//! `use super::*` pulls in the engine types and the small helpers these call
//! (`cap_error`, the `crate::tools` result types); `pinned_plan` lives here and
//! is re-imported by `mod.rs` for its own callers.

use super::*;

/// Render-ready detail for a finished tool call (carried on
/// [`HeadlessEvent::ToolResult`]). Owned strings, built fresh per call, each
/// field capped so a huge file/output doesn't bloat the event stream. Lets a UI
/// draw a diff / file / output card from the engine's data instead of guessing.
#[derive(Debug, Clone)]
pub enum ToolDetail {
    /// A file write or edit — before/after text for a diff card. For a fresh
    /// `FileWrite` (new file) `old` is empty (everything is an addition).
    Diff { path: String, old: String, new: String },
    /// A file read — the returned text body for an inline file card.
    FileRead { path: String, content: String },
    /// A shell command — its command line, exit code, and captured streams.
    Output {
        command: String,
        exit_code: Option<i64>,
        stdout: String,
        stderr: String,
    },
    /// A `Chart` tool call — the validated chart spec (kind/title/data) the UI
    /// draws as a real chart instead of showing the JSON.
    Chart { spec: serde_json::Value },
    /// A view tool call (`Diagram`, `Table`): the validated view, with its `id`,
    /// `kind` and `mode`, for the host to draw and save. See `tools/visualize.rs`.
    View { spec: serde_json::Value },
    /// An `Artifact` tool call — a self-contained HTML page saved to the app's
    /// artifacts dir. Carries the title + saved path; the UI reads the file on
    /// demand and renders it in a sandboxed viewer (the html isn't echoed on the
    /// event to keep it small + the model's context clean).
    Artifact { title: String, path: String },
    /// `ShowInApp` — the agent is pointing the user at a file. The host opens it
    /// in the Preview panel. Distinct from `FileRead`, which is the agent reading
    /// for itself: this one is *for the user to look at*.
    ShowFile { path: String, name: String },
    /// `AppPanel` — the agent is bringing up a dock panel (or closing the dock).
    /// `panel` is `None` when `close` is set. Display-only: the host switches
    /// what is on screen and nothing else happens.
    Panel { panel: Option<String>, close: bool },
    /// A page the agent opened in its browser, shown as a card in chat so the
    /// user can see WHAT it is looking at and open it themselves.
    ///
    /// Navigating used to produce a bare "Browser: navigate" chip — the agent
    /// could be looking at the app you just asked it to build and the chat said
    /// nothing about which page. The card carries the url and the page title, and
    /// the UI offers to open it in the app's own browser panel.
    Site { url: String, title: String },
    /// A screenshot the agent captured with the Browser tool, to SHOW the user in
    /// chat. `data_url` is a ready-to-render `data:image/...;base64,...`. This is
    /// how the agent "shares a screenshot" — the image renders inline in the
    /// reply, and the huge base64 is kept OUT of the model's own context (the
    /// model-facing tool result gets a short note instead). `alt` is a caption.
    Image { alt: String, data_url: String },
    /// A tool FAILED and had nothing better to show. Carries the reason so the UI
    /// can say why instead of rendering a bare failed chip.
    ///
    /// This existed only inside the engine before: a failing tool put its reason in
    /// `ToolResult.data.error`, the event carried `ok: false` and nothing else, and
    /// the reason was dropped. Neither the app nor `cn_probe` could explain a
    /// failure, which made a real `Glob` failure undiagnosable without re-deriving
    /// it from source. Only filled when no richer detail applies — a failing
    /// `ShellExec` still sends its `Output` (stderr is the better explanation).
    Error { message: String },
    /// The agent read one of the user's saved methods (how THEY like a task
    /// done) and is following it: the reply shows "Using your method: <title>",
    /// so the user can see it and tell it to stop or change.
    Method { name: String, title: String },
    /// The agent saved something that outlasts this chat: a method (`category` set,
    /// waiting on the user's approval) or a memory. The reply shows a chip, so a save
    /// a page talked it into can't pass unseen.
    Saved { kind: &'static str, name: String, title: String, category: String },
    Listing { target: String, content: String },
    /// A successful tool with no richer card (a decompiler, a recon capability,
    /// any host tool): its result as pretty JSON, capped, base64 fields left out.
    Data { content: String },
}

/// The `Data` fallback: `data` as pretty JSON without `*_b64` payloads, capped.
fn data_detail(data: &serde_json::Value) -> Option<ToolDetail> {
    const MAX: usize = 12_000;
    let mut data = data.clone();
    if let Some(map) = data.as_object_mut() {
        map.retain(|k, _| !k.ends_with("_b64"));
        if map.is_empty() {
            return None;
        }
    }
    if data.is_null() {
        return None;
    }
    let mut content = serde_json::to_string_pretty(&data).ok()?;
    if content.len() > MAX {
        content.truncate(content.floor_char_boundary(MAX));
        content.push_str("\n… (truncated)");
    }
    Some(ToolDetail::Data { content })
}

/// Why a call that never ran (a policy refused it, the person declined, nobody
/// answered, an install was refused) failed, for a person to read. These used
/// to reach the page with no detail: a red row that said nothing.
pub(crate) fn refusal_detail(result: &crate::tools::ToolResult) -> Option<ToolDetail> {
    if result.ok {
        return None;
    }
    let message = result
        .data
        .get("error")
        .or_else(|| result.data.get("message"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some(ToolDetail::Error { message: cap_error(message.to_string()) })
}

pub(crate) fn build_tool_detail(
    tu: &crate::tools::ToolUse,
    result: &crate::tools::ToolResult,
) -> Option<ToolDetail> {
    // A failure with no richer detail still has to explain itself — see
    // `ToolDetail::Error`. Computed AFTER the normal detail so tools that render
    // something useful on failure (ShellExec's stderr) keep doing so.
    if let Some(d) = build_tool_detail_inner(tu, result) {
        return Some(d);
    }
    if result.ok {
        return data_detail(&result.data);
    }
    if !result.ok {
        // Prefer a real reason. NEVER fall back to dumping the whole payload: a
        // failing `RunTests` returns full stdout/stderr under `ok: false` (the
        // tests failed, which is not a tool error), and stringifying that put a
        // multi-kilobyte JSON blob where the chip's one-line summary goes. The
        // model still receives the complete data in its tool result; only this
        // display string is condensed.
        let message = result
            .data
            .get("error")
            .or_else(|| result.data.get("message"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            // A failing TEST RUN has no `error` — the tool worked, the tests
            // didn't. Name them: "4 tests failed: test_mean_empty, …" is the
            // useful line, where a generic "reported a failure" tells the user
            // nothing they can act on.
            .or_else(|| {
                let failures = result.data.get("failures")?.as_array()?;
                let names: Vec<&str> = failures.iter().filter_map(|v| v.as_str()).collect();
                if names.is_empty() {
                    return None;
                }
                let shown: Vec<&str> = names.iter().copied().take(4).collect();
                let more = names.len().saturating_sub(shown.len());
                let tail = if more > 0 { format!(" (+{more} more)") } else { String::new() };
                Some(format!(
                    "{} test{} failed: {}{tail}",
                    names.len(),
                    if names.len() == 1 { "" } else { "s" },
                    shown.join(", ")
                ))
            })
            .unwrap_or_else(|| format!("{} reported a failure", result.name));
        return Some(ToolDetail::Error { message: cap_error(message) });
    }
    None
}

/// The screenshot a call captured, as a `data:` URL: the isolated `Browser`'s
/// `image_b64` (PNG), or the real browser's `{data: {format, base64}}`.
pub(crate) fn screenshot_data_url(tu: &crate::tools::ToolUse, result: &crate::tools::ToolResult) -> Option<String> {
    if !result.ok {
        return None;
    }
    let non_empty = |v: &serde_json::Value| v.as_str().filter(|s| !s.is_empty()).map(str::to_string);
    match tu.name.as_str() {
        "Browser" => result.data.get("image_b64").and_then(non_empty).map(|b| format!("data:image/png;base64,{b}")),
        // An image file the model opened.
        "FileRead" => {
            let b = result.data.get("image_b64").and_then(non_empty)?;
            let mime = result.data.get("mime").and_then(|v| v.as_str()).unwrap_or("image/png");
            Some(format!("data:{mime};base64,{b}"))
        }
        "mcp__browser__browser_screenshot" => {
            let d = result.data.get("data")?;
            let b = d.get("base64").and_then(non_empty)?;
            let format = d.get("format").and_then(|v| v.as_str()).unwrap_or("png").to_ascii_lowercase();
            let mime = if matches!(format.as_str(), "jpeg" | "jpg") { "jpeg" } else { "png" };
            Some(format!("data:image/{mime};base64,{b}"))
        }
        _ => None,
    }
}

/// Strip a screenshot's base64 out of the MODEL-facing tool result.
///
/// The image is shown to the user via `ToolDetail::Image`. As TEXT the bytes are
/// useless to the model and huge (77–228 KB per real-browser shot, re-sent every
/// turn). A model that can see images gets the shot as an IMAGE right after the
/// tool results instead (`see_images`, attached by the engine); one that can't is
/// told so, and pointed at `read`. A cheap no-op on every other call.
pub(crate) fn slim_browser_result_for_model(
    tu: &crate::tools::ToolUse,
    result: &crate::tools::ToolResult,
    see_images: bool,
) -> crate::tools::ToolResult {
    if screenshot_data_url(tu, result).is_none() {
        return result.clone();
    }
    let note = match (tu.name.as_str(), see_images) {
        ("FileRead", true) => "the image is attached right after these results for you to look at",
        ("FileRead", false) => {
            "this model can't see images. To learn what it shows, analyse its pixels with a script (for example Pillow), or ask the user to describe it"
        }
        (_, true) => "captured and shown to the user in chat; the image is attached right after these results for you to look at",
        (_, false) => "captured and shown to the user in chat. This model can't see images: use read for what is on the page",
    };
    let mut data = result.data.clone();
    if let Some(obj) = data.as_object_mut() {
        obj.remove("image_b64");
        if let Some(inner) = obj.get_mut("data").and_then(|d| d.as_object_mut()) {
            inner.remove("base64");
        }
        let key = if tu.name == "FileRead" { "view" } else { "screenshot" };
        obj.insert(key.to_string(), serde_json::Value::String(note.into()));
    }
    crate::tools::ToolResult { name: result.name.clone(), ok: result.ok, data }
}

/// The text a screenshot follow-up message starts with (see the engine).
pub(crate) const SCREENSHOT_FOLLOWUP: &str = "The screenshot you just took:";
/// What [`retire_older_screenshots`] leaves of one.
pub(crate) const SCREENSHOT_RETIRED: &str = "[an earlier screenshot, superseded by a newer one]";

/// Keep only the NEWEST screenshot as an image: flatten earlier screenshot
/// follow-ups to a line of text, so a browse-heavy run doesn't re-send every
/// shot it ever took (each is hundreds of KB on the wire).
pub(crate) fn retire_older_screenshots(messages: &mut [crate::auth::inference::ChatMessage]) {
    for m in messages.iter_mut() {
        let is_followup = m.content_parts.as_ref().is_some_and(|parts| {
            matches!(parts.first(), Some(crate::auth::inference::ContentPart::Text { text }) if text.starts_with(SCREENSHOT_FOLLOWUP))
        });
        if is_followup {
            m.content_parts = None;
            m.content = Some(SCREENSHOT_RETIRED.to_string());
        }
    }
}

/// The run's current plan, rendered for re-injection into a compaction summary.
///
/// Compaction folds old turns away; the TaskList lived in those turns, so without
/// this a long run can lose track of what it still owes the user mid-task. Only
/// the OUTSTANDING items are carried - a completed list is history and belongs in
/// the summary, not in the live plan. `None` when there is nothing pending.
pub(crate) fn pinned_plan(store: &crate::tasklist::TaskListStore) -> Option<String> {
    use crate::tools::TaskStatus;
    let items = store.snapshot();
    let open: Vec<String> = items
        .iter()
        .filter(|t| matches!(t.status, TaskStatus::Pending | TaskStatus::InProgress))
        .map(|t| {
            let mark = if matches!(t.status, TaskStatus::InProgress) { "in progress" } else { "pending" };
            format!("- [{mark}] {}", t.label)
        })
        .collect();
    if open.is_empty() {
        return None;
    }
    let done = items.len() - open.len();
    Some(format!("{}

({done} of {} already done.)", open.join("
"), items.len()))
}

fn build_tool_detail_inner(
    tu: &crate::tools::ToolUse,
    result: &crate::tools::ToolResult,
) -> Option<ToolDetail> {
    /// Cap a payload string so one big file/output can't bloat the event.
    fn cap(s: String) -> String {
        const MAX: usize = 12_000;
        if s.len() <= MAX {
            return s;
        }
        // Cap on a char boundary, then mark the truncation.
        let mut end = MAX;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}\n… (truncated)", &s[..end])
    }
    let arg = |k: &str| {
        tu.args
            .get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let data = |k: &str| {
        result
            .data
            .get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    // Prefer the value the tool actually wrote (in `result.data`) over what the
    // model sent in args — they diverge after a whitespace-tolerant FileEdit
    // recovery, where `result.data["old_string"]` is the real matched text.
    let pick = |k: &str| {
        let d = data(k);
        if d.is_empty() {
            arg(k)
        } else {
            d
        }
    };
    match tu.name.as_str() {
        // Only a SUCCESSFUL edit changed the file — a failed one must not render
        // a red/green diff card implying a change that never landed.
        "FileEdit" if result.ok => Some(ToolDetail::Diff {
            path: arg("path"),
            old: cap(pick("old_string")),
            new: cap(pick("new_string")),
        }),
        "FileWrite" if result.ok => Some(ToolDetail::Diff {
            path: arg("path"),
            old: String::new(),
            new: cap(pick("content")),
        }),
        // An image the model opened, shown in its chip. A big one stays out of the
        // chip: the card is saved with the chat and synced, and a multi-MB phone
        // screenshot there is too heavy (the model still sees it).
        "FileRead" if result.ok && result.data.get("image_b64").is_some() => screenshot_data_url(tu, result)
            .filter(|u| u.len() <= 1_500_000)
            .map(|data_url| ToolDetail::Image { alt: arg("path"), data_url }),
        "FileRead" if result.ok => {
            let content = data("content");
            if content.is_empty() {
                None
            } else {
                Some(ToolDetail::FileRead {
                    path: data("path"),
                    content: cap(content),
                })
            }
        }
        "ShellExec" => Some(ToolDetail::Output {
            command: arg("command"),
            exit_code: result.data.get("exit_code").and_then(|v| v.as_i64()),
            stdout: cap(data("stdout")),
            stderr: cap(data("stderr")),
        }),
        // One chat asked another: the chip opens to the question and the answer
        // (or why there is none), in the command-output drawer.
        "Chats" if arg("action") == "ask" => Some(ToolDetail::Output {
            command: arg("message"),
            exit_code: Some(if result.ok { 0 } else { 1 }),
            stdout: cap(data("reply")),
            stderr: cap(data("error")),
        }),
        // The Chart tool echoes its validated spec in `data` — hand it through for
        // the UI to draw (only when it validated ok).
        "Chart" if result.ok => Some(ToolDetail::Chart {
            spec: result.data.clone(),
        }),
        "Diagram" | "Table" if result.ok => result.data.get("view").map(|v| ToolDetail::View { spec: v.clone() }),
        // The Artifact tool wrote a self-contained HTML page; hand the UI the
        // title + saved path so it can render/open it (the html stays on disk).
        "ShowInApp" if result.ok => Some(ToolDetail::ShowFile {
            path: result.data.get("shown").and_then(|v| v.as_str()).unwrap_or_default().to_string(),
            name: result.data.get("name").and_then(|v| v.as_str()).unwrap_or_default().to_string(),
        }),
        "AppPanel" if result.ok => Some(ToolDetail::Panel {
            panel: result.data.get("panel").and_then(|v| v.as_str()).map(str::to_string),
            close: result.data.get("closed").and_then(|v| v.as_bool()).unwrap_or(false),
        }),
        "Methods" if result.ok && matches!(arg("action").as_str(), "read" | "get") => {
            let m = result.data.get("method");
            let field = |k: &str| m.and_then(|m| m.get(k)).and_then(|v| v.as_str()).unwrap_or_default().to_string();
            let (name, title) = (field("name"), field("title"));
            // "Using your method" is only true of one the user approved.
            (!name.is_empty() && field("source") != "agent")
                .then(|| ToolDetail::Method { title: if title.is_empty() { name.clone() } else { title }, name })
        }
        "Methods" if result.ok && matches!(arg("action").as_str(), "save" | "update") => {
            let m = result.data.get("saved");
            let field = |k: &str| m.and_then(|m| m.get(k)).and_then(|v| v.as_str()).unwrap_or_default().to_string();
            let name = field("name");
            (!name.is_empty()).then(|| ToolDetail::Saved { kind: "method", title: field("title"), category: field("category"), name })
        }
        "Memory" if result.ok && matches!(arg("action").as_str(), "remember" | "save" | "write" | "update") => {
            let name = data("remembered");
            (!name.is_empty()).then(|| ToolDetail::Saved { kind: "memory", title: arg("description"), category: String::new(), name })
        }
        "Artifact" if result.ok => Some(ToolDetail::Artifact {
            title: data("title"),
            path: data("path"),
        }),
        // A Browser screenshot: surface the captured image to the UI so it renders
        // inline in the reply — the agent "sharing a screenshot" with the user.
        // The base64 comes off `result.data.image_b64`; the model-facing copy of
        // that result has it stripped (see `slim_browser_result_for_model`), so it
        // lives only on this UI event, never in the model's context.
        // A page was opened/moved to: show it as a card. Checked BEFORE the
        // screenshot arm only for non-screenshot actions, so a capture still wins
        // when the agent explicitly took one.
        "Browser"
            if result.ok
                && matches!(arg("action").as_str(), "navigate" | "open" | "goto" | "reload" | "back" | "forward")
                && !data("url").is_empty() =>
        {
            Some(ToolDetail::Site {
                url: data("url"),
                // `text` is "Opened: <title>" from the navigate path; fall back to
                // the bare url rather than showing an empty card title.
                title: data("text")
                    .trim_start_matches("Opened:")
                    .trim()
                    .to_string(),
            })
        }
        // The browser's recorded traffic: a titled listing, so a person sees
        // what the agent looked at ("Request #3"), not "Browser step".
        "Browser"
            if result.ok
                && matches!(
                    arg("action").as_str(),
                    "network" | "requests" | "traffic" | "request" | "network_request" | "save_har" | "har" | "clear_network"
                        | "replay" | "resend" | "repeat"
                ) =>
        {
            let action = arg("action");
            let target = match action.as_str() {
                "request" | "network_request" => {
                    format!("Request #{}", tu.args.get("index").and_then(|v| v.as_u64()).unwrap_or(0))
                }
                "save_har" | "har" => format!("Traffic saved to {}", data("saved_to")),
                "clear_network" => "Traffic record cleared".into(),
                "replay" | "resend" | "repeat" => {
                    format!("Request #{} sent again", tu.args.get("index").and_then(|v| v.as_u64()).unwrap_or(0))
                }
                _ if !arg("filter").is_empty() => format!("Requests matching {}", arg("filter")),
                _ => "Recorded requests".into(),
            };
            Some(ToolDetail::Listing { target, content: data("text") })
        }
        // A sign-in with a saved login: which account, never a secret.
        "Browser" if result.ok && matches!(arg("action").as_str(), "login" | "sign_in" | "signin" | "log_in") => {
            Some(ToolDetail::Listing { target: format!("Signed in as {}", arg("account")), content: data("text") })
        }
        "Browser" if result.ok && !data("image_b64").is_empty() => Some(ToolDetail::Image {
            alt: {
                let a = arg("action");
                if a.is_empty() { "Screenshot".to_string() } else { format!("Browser {a}") }
            },
            data_url: format!("data:image/png;base64,{}", data("image_b64")),
        }),
        // The real browser's screenshot: the tool said "rendered inline for the
        // user", but nothing built the card, so the user never saw it.
        "mcp__browser__browser_screenshot" => screenshot_data_url(tu, result)
            .map(|data_url| ToolDetail::Image { alt: "Browser screenshot".to_string(), data_url }),
        "ListDir" | "FindFolders" | "Glob" | "Grep" if result.ok => {
            let items = |k: &str| result.data.get(k).and_then(|v| v.as_array()).cloned().unwrap_or_default();
            let field = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or_default().to_string();
            let (target, lines): (String, Vec<String>) = match tu.name.as_str() {
                // Folders first with a trailing slash, like `ls -p`.
                "ListDir" => (
                    data("path"),
                    items("entries")
                        .iter()
                        .map(|e| {
                            let name = field(e, "name");
                            if field(e, "entry_type") == "dir" { format!("{name}/") } else { name }
                        })
                        .collect(),
                ),
                "FindFolders" => (arg("query"), items("folders").iter().map(|f| field(f, "path")).collect()),
                // The pattern(s) matched, not the folder (that's a local path).
                "Glob" => (
                    items("patterns").iter().filter_map(|p| p.as_str()).collect::<Vec<_>>().join(", "),
                    items("matches").iter().filter_map(|m| m.as_str().map(str::to_string)).collect(),
                ),
                _ => (
                    pick("pattern"),
                    items("matches")
                        .iter()
                        .map(|m| format!("{}:{}: {}", field(m, "file"), m.get("line").and_then(|l| l.as_u64()).unwrap_or(0), field(m, "text")))
                        .collect(),
                ),
            };
            // Found nothing: nothing to expand.
            if lines.is_empty() {
                return None;
            }
            let mut content = lines.join("\n");
            if result.data.get("truncated").and_then(|v| v.as_bool()) == Some(true) {
                content.push_str("\n… (more not shown)");
            }
            Some(ToolDetail::Listing { target, content: cap(content) })
        }
        _ => None,
    }
}

#[cfg(test)]
mod listing_tests {
    use super::{build_tool_detail, ToolDetail};
    use crate::tools::{ToolResult, ToolUse};

    fn detail(name: &str, args: serde_json::Value, data: serde_json::Value) -> Option<ToolDetail> {
        let tu = ToolUse { name: name.into(), args };
        build_tool_detail(&tu, &ToolResult { name: name.into(), ok: true, data })
    }

    #[test]
    fn listings_and_searches_carry_what_they_found() {
        let d = detail(
            "ListDir",
            serde_json::json!({"path": "C:/w"}),
            serde_json::json!({"path": "C:/w", "entries": [{"name": "src", "entry_type": "dir"}, {"name": "notes.txt", "entry_type": "file"}]}),
        );
        assert!(matches!(d, Some(ToolDetail::Listing { ref target, ref content }) if target == "C:/w" && content == "src/\nnotes.txt"));
        let d = detail(
            "Grep",
            serde_json::json!({"pattern": "todo"}),
            serde_json::json!({"pattern": "todo", "matches": [{"file": "a.rs", "line": 3, "text": "// todo"}], "truncated": true}),
        );
        assert!(matches!(d, Some(ToolDetail::Listing { ref content, .. }) if content == "a.rs:3: // todo\n… (more not shown)"));
        let d = detail("Glob", serde_json::json!({}), serde_json::json!({"root": "/r", "patterns": ["*.rs"], "matches": ["x.rs", "y.rs"]}));
        assert!(matches!(d, Some(ToolDetail::Listing { ref target, ref content }) if target == "*.rs" && content == "x.rs\ny.rs"));
    }

    #[test]
    fn a_tool_without_a_card_sends_its_result_without_base64() {
        let d = detail(
            "GhidraDecompile",
            serde_json::json!({"binary": "/w/a.so"}),
            serde_json::json!({"functions": [{"name": "f", "code": "int f() {}"}], "image_b64": "AAAA"}),
        );
        match d {
            Some(ToolDetail::Data { content }) => {
                assert!(content.contains("int f() {}"));
                assert!(!content.contains("image_b64"));
            }
            other => panic!("expected Data, got {other:?}"),
        }
        let big = "\u{4e2d}".repeat(10_000);
        match detail("BinaryRecon", serde_json::json!({}), serde_json::json!({ "text": big })) {
            Some(ToolDetail::Data { content }) => assert!(content.len() < 12_100 && content.ends_with("(truncated)")),
            other => panic!("expected capped Data, got {other:?}"),
        }
        assert!(detail("TaskList", serde_json::json!({}), serde_json::json!({})).is_none());
    }
}

pub const EXTENSION_STORE_URL: &str =
    "https://chromewebstore.google.com/detail/cyberneurova/iihibnlinmkkhinmjjjbfblfmogpfjlg";

pub(crate) fn bot_check_kind(url: Option<&str>, text: Option<&str>, error: Option<&str>) -> Option<&'static str> {
    let mut hay: String = url.unwrap_or("").to_lowercase();
    hay.push(' ');
    hay.extend(text.unwrap_or("").chars().take(6000).flat_map(char::to_lowercase));
    hay.push(' ');
    hay.extend(error.unwrap_or("").chars().take(1000).flat_map(char::to_lowercase));
    const CHECKS: &[(&str, &str)] = &[
        ("challenges.cloudflare.com", "Cloudflare challenge"),
        ("cf-chl", "Cloudflare challenge"),
        ("checking your browser before accessing", "Cloudflare challenge"),
        ("verify you are human", "human verification"),
        ("verifying you are human", "human verification"),
        ("are you a robot", "robot check"),
        ("i'm not a robot", "reCAPTCHA"),
        ("unusual traffic from your computer", "unusual-traffic block"),
        ("press & hold", "press-and-hold check"),
        ("please enable js and disable any ad blocker", "bot-protection wall"),
        ("access to this page has been denied", "bot-protection wall"),
    ];
    if let Some((_, kind)) = CHECKS.iter().find(|(needle, _)| hay.contains(needle)) {
        return Some(kind);
    }
    // Bare "captcha" words also appear in ordinary articles ABOUT captchas, so
    // they only count on a short page — which is what a challenge page is.
    let short_page = text.map_or(true, |t| t.chars().count() < 2500);
    const WEAK: &[(&str, &str)] = &[("recaptcha", "reCAPTCHA"), ("hcaptcha", "hCaptcha"), ("captcha", "CAPTCHA")];
    if short_page {
        if let Some((_, kind)) = WEAK.iter().find(|(needle, _)| hay.contains(needle)) {
            return Some(kind);
        }
    }
    None
}

/// Whether this run can reach the user's own browser, from real state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BrowserReach {
    /// The `mcp__browser__*` tools are in this run.
    Connected,
    /// The user's Browser control switch is off.
    SwitchedOff,
    /// The switch is on, no extension is connected.
    NotConnected,
    /// A sub-agent never gets these tools, connected or not.
    SubAgent,
    /// Connected and on, but this run isn't given them (a co-worker's scoped tools).
    NotInThisRun,
}

/// Which [`BrowserReach`] this run has. `is_top_level` is `cfg.allow_spawn`.
pub(crate) fn browser_reach(is_top_level: bool, registry: &[Box<dyn crate::tools::Tool>]) -> BrowserReach {
    if registry.iter().any(|t| t.name().starts_with("mcp__browser__")) {
        return BrowserReach::Connected;
    }
    if !is_top_level {
        return BrowserReach::SubAgent;
    }
    if !crate::preferences::Preferences::load().browser_control {
        return BrowserReach::SwitchedOff;
    }
    if crate::browser_bridge::is_connected() { BrowserReach::NotInThisRun } else { BrowserReach::NotConnected }
}

pub(crate) fn not_connected_line(peer_error: Option<(String, String)>, dev_setting: bool) -> String {
    let why = match peer_error.as_ref().map(|(code, _)| code.as_str()) {
        Some("extension_signed_out") => {
            "Their extension reached this app but is signed out: ask them to sign in from the extension's side panel. "
        }
        Some("account_mismatch") => {
            "Their extension is signed into a different CyberNeurova account than this app: ask them to sign it into this one. "
        }
        Some("protocol_mismatch") => "Their extension and this app are on incompatible versions: ask them to update both. ",
        _ => "",
    };
    let dev = if dev_setting { DEV_BUILD_HINT } else { "" };
    format!(
        "Browser control is on, but no browser is connected. {why}If a task needs their sign-ins or tabs, or they ask \
         for their own browser (\"use my Brave/Chrome\"), say so at once, before anything else, and don't quietly use \
         `Browser` instead: tell them to open Chrome, Edge or Brave with the extension ({EXTENSION_STORE_URL}), which \
         connects by itself. {dev}There are no other browser tools to find: don't call LoadTools, AppGuide or MCP \
         connectors looking for one."
    )
}

const DEV_BUILD_HINT: &str = "If they loaded the extension unpacked (developer mode), this app only connects to it with \
     Settings \u{2192} Connectors \u{2192} \"Accept the developer build of the extension\" on, then a reload of the \
     extension. ";

/// Hosts that only exist to sign people in. A redirect to one from another host
/// is a wall; a site's own text about signing in isn't.
fn is_sign_in_host(host: &str) -> bool {
    const HOSTS: &[&str] = &[
        "accounts.google.com", "login.microsoftonline.com", "login.microsoft.com", "login.live.com",
        "appleid.apple.com", "idmsa.apple.com", "signin.aws.amazon.com", "id.atlassian.com",
        "login.yahoo.com", "auth0.com", "okta.com", "oktapreview.com", "onelogin.com", "duosecurity.com",
        "pingidentity.com",
    ];
    HOSTS.iter().any(|h| host == *h || host.ends_with(&format!(".{h}")))
        || matches!(host.split('.').next(), Some("login" | "signin" | "sso"))
}

/// Is this built-in-browser page a sign-in wall? Reliable signs only: a visible
/// password field, a 401 or 403 on the main document, a redirect to a sign-in host
/// from another one. Text saying "Sign in" is on half the web's public pages, so
/// the page's text isn't an input here. Returns the `login_wall` flag.
pub(crate) fn login_wall_kind(
    password_field_visible: bool,
    main_document_status: u16,
    came_from: Option<&str>,
    now_at: Option<&str>,
) -> Option<&'static str> {
    if password_field_visible {
        return Some("password_field");
    }
    match main_document_status {
        401 => return Some("http_401"),
        403 => return Some("http_403"),
        _ => {}
    }
    let (from, to) = (came_from.and_then(site_gate::url_host)?, now_at.and_then(site_gate::url_host)?);
    (from != to && is_sign_in_host(&to) && !is_sign_in_host(&from)).then_some("sign_in_redirect")
}

/// The note added to a Browser result that hit a sign-in wall.
pub(crate) fn login_wall_note(url: Option<&str>, reach: BrowserReach) -> String {
    const LEAD: &str = "This page wants a sign-in, and the built-in browser is never signed in to anything. Do NOT type a \
                        password here or anywhere, and don't ask the user for one: they sign in themselves.";
    let site = url.unwrap_or("this page");
    match reach {
        BrowserReach::Connected => format!(
            "{LEAD} The user's own browser IS connected, with their real sign-ins: do this step there. Call \
             mcp__browser__browser_navigate with {site} and carry on with the mcp__browser__* tools. The app asks the \
             user on a card before it touches a site, so just make the call; if they decline, say so and stop this part."
        ),
        BrowserReach::SwitchedOff => format!(
            "{LEAD} Browser control (the user's own browser, through the extension) is switched OFF. Ask them whether \
             to turn it on; with their yes, use AppSettings if you have it, otherwise they use Settings \u{2192} \
             Connectors \u{2192} Browser control. Don't retry this page until it's on."
        ),
        BrowserReach::NotConnected => format!(
            "{LEAD} The user's own browser isn't connected, so there is no way through in this run: don't retry and \
             don't look for one (no LoadTools, AppGuide, shell or other sites). Tell the user NOW, once: {site} needs \
             them signed in, and with the CyberNeurova extension in Chrome, Edge or Brave you can use their own \
             signed-in browser: {EXTENSION_STORE_URL}. Then do any part of the task that doesn't need this page; if \
             there is none, end your turn with that message."
        ),
        BrowserReach::SubAgent => format!(
            "{LEAD} You're a sub-agent, and sub-agents can't use the user's own browser, connected or not. Don't try to \
             get in, and don't tell anyone to install anything. Finish what doesn't need this page and say in your \
             report: {site} needs the main agent to use the user's signed-in browser."
        ),
        BrowserReach::NotInThisRun => format!(
            "{LEAD} The user's own browser isn't available to this run. Don't retry. Say in your reply that {site} \
             needs them signed in, and finish what doesn't need it."
        ),
    }
}

/// The note added to a Browser result that landed on a bot check.
pub(crate) fn bot_check_note(kind: &str, reach: BrowserReach) -> String {
    if reach == BrowserReach::SubAgent {
        return format!(
            "This page is a bot check ({kind}). Do NOT try to solve or get around it, and don't retry. You're a \
             sub-agent, and sub-agents can't use the user's own browser, connected or not, so don't tell anyone to \
             install anything. Finish what doesn't need this page and say in your report that it needs the main \
             agent to use the user's browser."
        );
    }
    if reach == BrowserReach::Connected {
        format!(
            "This page is a bot check ({kind}). Do NOT try to solve or get around it. Do this step in the \
             user's real browser instead (the mcp__browser__* tools), where they can complete the check \
             themselves if it appears."
        )
    } else {
        // "Carry on with the rest of the task" alone sent a task with nothing else to
        // do looking for another way in (LoadTools, AppGuide, checking whether
        // Browser control came online, retries) until it ran out of steps without
        // ever telling the user (v0.1.64 gate, 2 of 2).
        format!(
            "This page is a bot check ({kind}): the site blocks automated browsers. Do NOT try to solve or \
             get around it, and don't retry. Browser control (the user's own browser) isn't connected in \
             this run, so there is no other way through: don't look for one (no LoadTools, AppGuide or \
             retries for this page). Tell the user NOW in your reply that the site showed a bot check, and \
             offer the CyberNeurova browser extension so this step can run in their own browser, where \
             they can complete the check: {EXTENSION_STORE_URL} (then Settings → Browser control on). Then \
             do any other part of the task that doesn't need this page; if there is none, end your turn \
             with that message."
        )
    }
}

#[cfg(test)]
mod bot_check_tests {
    use super::{bot_check_kind, bot_check_note, login_wall_kind, login_wall_note, BrowserReach};

    #[test]
    fn common_challenge_pages_are_recognised() {
        assert_eq!(bot_check_kind(Some("https://x.com/"), Some("Just a moment... Verify you are human by completing the action below."), None), Some("human verification"));
        assert_eq!(bot_check_kind(Some("https://challenges.cloudflare.com/cdn-cgi"), None, None), Some("Cloudflare challenge"));
        assert!(bot_check_kind(None, Some("Our systems have detected unusual traffic from your computer network."), None).is_some());
        assert!(bot_check_kind(None, Some("<iframe title=\"reCAPTCHA\">"), None).is_some());
    }

    #[test]
    fn normal_pages_are_not_flagged_and_text_is_char_safe() {
        assert_eq!(bot_check_kind(Some("https://docs.rs/serde"), Some("Serde is a framework for serializing"), None), None);
        assert_eq!(bot_check_kind(None, Some(&"Привет мир 你好 ".repeat(2000)), None), None);
        // A long article that merely MENTIONS captchas is not a challenge page.
        let article = format!("How CAPTCHA systems work. {}", "Lorem ipsum dolor sit amet. ".repeat(200));
        assert_eq!(bot_check_kind(Some("https://blog.example/captcha-history"), Some(&article), None), None);
    }

    #[test]
    fn the_note_points_to_the_extension_when_not_connected() {
        let plain = super::not_connected_line(None, true);
        assert!(plain.contains("Accept the developer build") && plain.contains("don't call LoadTools"));
        let no_switch = super::not_connected_line(None, false);
        assert!(!no_switch.contains("Accept the developer build"), "a host without the switch never points to it");
        assert!(no_switch.contains("don't call LoadTools"));
        assert!(plain.contains("say so at once"), "asked for their own browser: say so, don't quietly use Browser");
        let out = super::not_connected_line(Some(("extension_signed_out".into(), "Sign in…".into())), false);
        assert!(out.contains("signed out") && out.contains("side panel"));
        assert!(super::not_connected_line(Some(("account_mismatch".into(), String::new())), false).contains("different CyberNeurova account"));
        assert!(bot_check_note("CAPTCHA", BrowserReach::NotConnected).contains("chromewebstore.google.com"));
        assert!(bot_check_note("CAPTCHA", BrowserReach::Connected).contains("mcp__browser__"));
        assert!(!bot_check_note("CAPTCHA", BrowserReach::Connected).contains("chromewebstore"));
        // A sub-agent is never told to install what may already be connected.
        assert!(!bot_check_note("CAPTCHA", BrowserReach::SubAgent).contains("chromewebstore"));
    }

    /// The reliable signs flag a wall. Text about signing in isn't an input at all,
    /// and a page with none of the signs passes whatever it says (the real page
    /// check is `live_login_wall_cdp_signals`).
    #[test]
    fn login_walls_are_reliable_signs_only() {
        let at = |u: &'static str| Some(u);
        assert_eq!(login_wall_kind(true, 200, None, None), Some("password_field"));
        assert_eq!(login_wall_kind(false, 401, None, None), Some("http_401"));
        assert_eq!(login_wall_kind(false, 403, None, None), Some("http_403"));
        assert_eq!(
            login_wall_kind(false, 200, at("https://app.example.com/x"), at("https://accounts.google.com/signin")),
            Some("sign_in_redirect")
        );
        assert_eq!(
            login_wall_kind(false, 200, at("https://app.example.com/x"), at("https://acme.okta.com/login")),
            Some("sign_in_redirect")
        );
        assert_eq!(login_wall_kind(false, 200, at("https://app.example.com"), at("https://login.example.com/")), Some("sign_in_redirect"));
        // A public page, wherever its "Sign in" link is.
        assert_eq!(login_wall_kind(false, 200, at("https://news.example.com/"), at("https://news.example.com/")), None);
        // Going to the sign-in host on purpose, or moving within sign-in hosts: no redirect wall.
        assert_eq!(login_wall_kind(false, 200, at("https://accounts.google.com/"), at("https://accounts.google.com/x")), None);
        assert_eq!(login_wall_kind(false, 200, at("https://accounts.google.com/"), at("https://login.live.com/")), None);
        // A look-alike of a sign-in host, and a plain other site, aren't walls.
        assert_eq!(login_wall_kind(false, 200, at("https://a.com/"), at("https://accounts.google.com.evil.test/")), None);
        assert_eq!(login_wall_kind(false, 200, at("https://a.com/"), at("https://b.com/")), None);
        assert_eq!(login_wall_kind(false, 404, None, None), None);
    }

    #[test]
    fn the_login_wall_note_says_whats_true_right_now() {
        let url = Some("https://site.example/x");
        let note = |r| login_wall_note(url, r);
        for r in [BrowserReach::Connected, BrowserReach::SwitchedOff, BrowserReach::NotConnected, BrowserReach::SubAgent, BrowserReach::NotInThisRun] {
            assert!(note(r).contains("Do NOT type a password"), "{r:?}");
        }
        assert!(note(BrowserReach::Connected).contains("mcp__browser__browser_navigate") && note(BrowserReach::Connected).contains("site.example"));
        assert!(!note(BrowserReach::Connected).contains("chromewebstore"));
        assert!(note(BrowserReach::SwitchedOff).contains("switched OFF") && !note(BrowserReach::SwitchedOff).contains("chromewebstore"));
        let missing = note(BrowserReach::NotConnected);
        assert!(missing.contains("chromewebstore.google.com") && missing.contains("don't retry") && missing.contains("once"));
        let sub = note(BrowserReach::SubAgent);
        assert!(sub.contains("sub-agent") && !sub.contains("chromewebstore") && !sub.contains("mcp__browser__"));
        assert!(!note(BrowserReach::NotInThisRun).contains("chromewebstore"));
    }

    /// In a sub-agent the tools are stripped even when the extension is connected,
    /// so "no tools" there must read as a sub-agent, not as "not connected".
    #[test]
    fn a_sub_agent_reads_as_a_sub_agent() {
        assert_eq!(super::browser_reach(false, &[]), BrowserReach::SubAgent);
    }
}

/// The site (host) of a URL, lowercased — `None` for non-web URLs.
pub(crate) fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r)?;
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.split(':').next()?.trim().to_lowercase();
    (!host.is_empty()).then_some(host)
}

pub(crate) fn is_interactive_browser_action(args: &serde_json::Value) -> bool {
    let a = args.get("action").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
    matches!(a.as_str(), "click" | "click_at" | "clickat" | "type" | "fill" | "insert_text" | "key_press" | "key")
}

#[cfg(test)]
mod bot_check_guard_tests {
    use super::{is_interactive_browser_action, url_host};

    #[test]
    fn hosts_and_interactive_actions() {
        assert_eq!(url_host("https://www.Google.com/recaptcha/api2/demo?x=1").as_deref(), Some("www.google.com"));
        assert_eq!(url_host("http://user@site.io:8080/p").as_deref(), Some("site.io"));
        assert_eq!(url_host("about:blank"), None);
        assert!(is_interactive_browser_action(&serde_json::json!({"action": "click", "selector": "#x"})));
        assert!(is_interactive_browser_action(&serde_json::json!({"action": "click_at", "x": 1, "y": 2})));
        assert!(!is_interactive_browser_action(&serde_json::json!({"action": "read"})));
        assert!(!is_interactive_browser_action(&serde_json::json!({"action": "navigate", "url": "https://a.b"})));
    }
}

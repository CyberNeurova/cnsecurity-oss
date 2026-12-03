//! Binary decompilation + function metrics (binary-analysis Phase 2) via
//! **rizin** (`rizin -A -q -c <cmd> <file>`).
//!
//! - `FunctionTable` runs `aflj` (analyze-all + list functions as JSON) and
//!   returns a table ranked by the metric the user cares about: instruction
//!   count ("lines"), callers (in-degree — "called many times"), callees
//!   (out-degree — "calls a lot of others"), size, or cyclomatic complexity.
//! - `DecompileFunction` runs `pdc` (pseudo-decompile) at a function and
//!   returns the decompiled C-ish text.
//!
//! Local-first (samples never leave the machine; works offline). rizin is
//! resolved via the Tools Center then PATH; a friendly install hint is
//! returned if it's missing..

use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use super::{resolve_bundled_binary, Tool, ToolResult};
pub use crate::tools::FunctionEntry;

/// `aaa` (analyze-all) can be slow on large binaries; give it room.
const TIMEOUT_SECS: u64 = 180;
const OUTPUT_CAP_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_LIMIT: usize = 40;


/// Parse rizin `aflj` JSON (an array of function objects) into our table.
/// Missing fields default to 0 so a rizin version that omits one doesn't
/// break the whole parse.
pub fn parse_aflj(json: &str) -> Result<Vec<FunctionEntry>, String> {
    let v: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("bad aflj JSON: {e}"))?;
    let arr = v.as_array().ok_or_else(|| "aflj output is not an array".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for f in arr {
        let u = |k: &str| f.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
        out.push(FunctionEntry {
            name: f
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("(unnamed)")
                .to_string(),
            addr: u("offset"),
            size: u("size"),
            instrs: u("ninstrs"),
            blocks: u("nbbs"),
            complexity: u("cc"),
            callers: u("indegree"),
            callees: u("outdegree"),
        });
    }
    Ok(out)
}

/// Sort key for the function table — maps the user's plain-language asks.
fn sort_key(e: &FunctionEntry, by: &str) -> u64 {
    match by {
        "callers" | "indegree" | "called_most" => e.callers,
        "callees" | "outdegree" | "fan_out" => e.callees,
        "size" => e.size,
        "complexity" | "cc" => e.complexity,
        // default: "instrs" / "lines"
        _ => e.instrs,
    }
}

/// Whether `by` selects the composite "interest" ranking (handled
/// specially because it needs name signals, not just one numeric field).
fn is_interest_sort(by: &str) -> bool {
    matches!(by, "interesting" | "interest" | "suspicious" | "triage")
}

/// Name-based suspicion signals. Lowercases the function name and returns
/// a label for each capability family it hints at (crypto, network, exec,
/// persistence, anti-analysis). Heuristic — a name match is a HINT to look,
/// not proof; the agent confirms by decompiling. Returned labels double as
/// the human-readable "why this is interesting" reasons.
fn name_suspicion(name: &str) -> Vec<&'static str> {
    let n = name.to_lowercase();
    let any = |needles: &[&str]| needles.iter().any(|k| n.contains(k));
    let mut out = Vec::new();
    if any(&[
        "crypt", "aes", "des", "rc4", "rsa", "sha", "md5", "cipher", "xor",
        "encrypt", "decrypt", "base64", "_key",
    ]) {
        out.push("crypto");
    }
    if any(&[
        "socket", "connect", "recv", "send", "http", "url", "dns", "bind",
        "listen", "curl", "request", "download", "upload", "wsa",
    ]) {
        out.push("network");
    }
    if any(&[
        "exec", "system", "popen", "fork", "spawn", "shell", "createprocess",
        "winexec", "loadlibrary", "dlopen", "ptrace_exec",
    ]) {
        out.push("exec");
    }
    if any(&[
        "regset", "regcreate", "registry", "writefile", "chmod", "startup",
        "autorun", "schtask", "service",
    ]) {
        out.push("persistence");
    }
    if any(&["ptrace", "isdebugger", "isdebuggerpresent", "antivm", "antidbg", "vmdetect"]) {
        out.push("anti-analysis");
    }
    out
}

/// Composite "interest" score for triage + the reasons behind it, so the
/// agent dives into the functions that matter (hubs, big/complex routines,
/// anything touching crypto/network/exec) instead of reading thousands
/// blindly. Pure function over a [`FunctionEntry`] — no external calls.
fn interest_score(e: &FunctionEntry) -> (u64, Vec<String>) {
    let mut reasons: Vec<String> = Vec::new();
    // Structural weight: hubs (high fan-in) and big/complex routines first.
    let mut score = e.instrs + e.complexity.saturating_mul(5) + e.callers.saturating_mul(8);
    if e.callers >= 5 {
        reasons.push(format!("hot ({} callers)", e.callers));
    }
    if e.complexity >= 10 {
        reasons.push(format!("complex (cc {})", e.complexity));
    }
    if e.callees >= 10 {
        reasons.push(format!("fan-out ({} callees)", e.callees));
    }
    if e.instrs >= 200 {
        reasons.push(format!("large ({} instr)", e.instrs));
    }
    // Name signals: each capability family is a strong "look here" bump.
    for sig in name_suspicion(&e.name) {
        score = score.saturating_add(250);
        reasons.push(sig.to_string());
    }
    (score, reasons)
}

enum RizinErr {
    NotFound,
    Other(String),
}

/// A function name, symbol or address as rizin's seek takes it (`main`,
/// `sym.imp.printf`, `fcn.00401000`, `0x401000`, `entry0+0x10`). Nothing else
/// may reach `-c`: rizin chains commands with `;` and runs a shell with `!`, so
/// an unchecked value is a command on whatever machine rizin runs on.
pub(crate) fn rizin_target_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '$' | '+' | '-'))
}

fn bad_target(tool: &str, value: &str) -> ToolResult {
    ToolResult {
        name: tool.to_string(),
        ok: false,
        data: serde_json::json!({
            "error": "give one function name, symbol or address (letters, digits and _ . : $ + - only), for example main, sym.imp.printf or 0x401000",
            "got": value,
        }),
    }
}

/// Run `rizin -A -q -c <cmd> <path>` and return stdout (capped). `-A`
/// analyzes on load; `-q` quits after the command. Runs in the run's sandbox
/// when it has one (`tools::contained`).
async fn run_rizin(cmd: &str, path: &str) -> Result<String, RizinErr> {
    use super::contained::{place, resolve, Place, NOT_FOUND};
    let host_path = resolve(path);
    match place().map_err(RizinErr::Other)? {
        Place::Here => run_rizin_here(cmd, &host_path.to_string_lossy()).await,
        Place::Container(c) => {
            let inner = c.inner_path(&host_path).map_err(RizinErr::Other)?;
            let out = c
                .run(&["rizin", "-A", "-q", "-c", cmd, &inner], Duration::from_secs(TIMEOUT_SECS))
                .await
                .map_err(RizinErr::Other)?;
            if out.exit_code == Some(NOT_FOUND) {
                return Err(RizinErr::Other(format!(
                    "rizin isn't installed in this run's sandbox ({}); it ships only in x86-64 images. Use GhidraDecompile instead.",
                    c.label()
                )));
            }
            if out.timed_out {
                return Err(RizinErr::Other(format!("rizin timed out after {TIMEOUT_SECS}s")));
            }
            let mut text = out.stdout;
            if text.len() > OUTPUT_CAP_BYTES {
                let cut = text.floor_char_boundary(OUTPUT_CAP_BYTES);
                text.truncate(cut);
            }
            Ok(text)
        }
    }
}

async fn run_rizin_here(cmd: &str, path: &str) -> Result<String, RizinErr> {
    let bin = resolve_bundled_binary("rizin");
    let mut c = Command::new(&bin);
    c.arg("-A")
        .arg("-q")
        .arg("-c")
        .arg(cmd)
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    // In the app's job, and killed if the wait is dropped (a timeout).
    c.kill_on_drop(true);
    crate::agent_job::prepare(&mut c);
    let mut child = match c.spawn() {
        Ok(c) => {
            crate::agent_job::adopt(&c);
            c
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(RizinErr::NotFound),
        Err(e) => return Err(RizinErr::Other(format!("spawn failed: {e}"))),
    };
    let mut stdout = child.stdout.take();
    let mut buf = Vec::new();
    // Keep a read failure rather than discarding it: a partial decompilation
    // returned as if complete is worse than an error, because the caller reasons
    // about truncated output as though that were the whole function.
    let mut read_err: Option<String> = None;
    let read = async {
        if let Some(s) = stdout.as_mut() {
            if let Err(e) = s.take(OUTPUT_CAP_BYTES as u64).read_to_end(&mut buf).await {
                read_err = Some(e.to_string());
            }
        }
    };
    match tokio::time::timeout(Duration::from_secs(TIMEOUT_SECS), async {
        read.await;
        let _ = child.wait().await;
    })
    .await
    {
        Ok(()) => match read_err {
            None => Ok(String::from_utf8_lossy(&buf).to_string()),
            Some(e) => Err(RizinErr::Other(format!(
                "rizin output could not be read fully ({e}); {} bytes recovered",
                buf.len()
            ))),
        },
        Err(_) => {
            let _ = child.start_kill();
            Err(RizinErr::Other(format!(
                "rizin timed out after {TIMEOUT_SECS}s"
            )))
        }
    }
}

fn not_installed(name: &str, path: &str) -> ToolResult {
    ToolResult {
        name: name.to_string(),
        ok: false,
        data: serde_json::json!({
            "error": "rizin isn't installed. Install it from the Tools Center in Research \
                      (account menu \u{2192} Tools), or `winget install rizin.rizin` / \
                      `apt install rizin` / `brew install rizin` and ensure it's on PATH.",
            "path": path,
        }),
    }
}

// ---- FunctionTable --------------------------------------------------------

pub struct FunctionTable;
impl FunctionTable {
    pub fn new() -> Self {
        Self
    }
}
impl Default for FunctionTable {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize)]
struct FunctionTableArgs {
    path: String,
    #[serde(default)]
    sort_by: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

#[async_trait::async_trait]
impl Tool for FunctionTable {
    fn name(&self) -> &'static str {
        "FunctionTable"
    }
    fn description(&self) -> &'static str {
        "Decompile-analyze a binary with rizin and return a ranked function \
         table: name, address, size, instruction count, basic blocks, cyclomatic \
         complexity, caller count (in-degree) and callee count (out-degree). \
         `sort_by`: instrs (lines, default) | callers (called most often) | \
         callees (fan-out) | size | complexity | interesting (composite triage: \
         hubs + big/complex + crypto/network/exec name signals, with a \
         `interest_reasons` map explaining each pick). `limit` caps rows \
         (default 40). Use this to PICK which functions to dive into instead of \
         reading the whole binary; then DecompileFunction on the chosen ones."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"path": "/abs/path/to/binary", "sort_by": "callers", "limit": 40}"#
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: FunctionTableArgs = match serde_json::from_value(args.clone()) {
            Ok(p) => p,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({ "error": format!("invalid args: {e}"), "args_received": args }),
                }
            }
        };
        let by = parsed.sort_by.clone().unwrap_or_else(|| "instrs".to_string());
        let limit = parsed.limit.unwrap_or(DEFAULT_LIMIT).min(500);
        let name = self.name().to_string();
        match run_rizin("aflj", &parsed.path).await {
            Ok(stdout) => match parse_aflj(stdout.trim()) {
                Ok(mut funcs) => {
                    let total = funcs.len();
                    // "interesting" is a composite triage rank (structure +
                    // name signals); every other mode is a single field.
                    let mut interest_reasons: serde_json::Map<String, serde_json::Value> =
                        serde_json::Map::new();
                    if is_interest_sort(&by) {
                        funcs.sort_by(|a, b| interest_score(b).0.cmp(&interest_score(a).0));
                        funcs.truncate(limit);
                        for f in &funcs {
                            let reasons = interest_score(f).1;
                            if !reasons.is_empty() {
                                interest_reasons.insert(
                                    f.name.clone(),
                                    serde_json::Value::Array(
                                        reasons
                                            .into_iter()
                                            .map(serde_json::Value::String)
                                            .collect(),
                                    ),
                                );
                            }
                        }
                    } else {
                        funcs.sort_by(|a, b| sort_key(b, &by).cmp(&sort_key(a, &by)));
                        funcs.truncate(limit);
                    }
                    // Phase 3 — surface the ranked table in the dock Binary
                    // panel (process-global store) so the user can see which
                    // functions matter without re-reading the chat.
                    crate::binary_store::BinaryAnalysisStore::get()
                        .push_function_table(
                            crate::binary_store::FunctionTableSnapshot {
                                path: parsed.path.clone(),
                                total,
                                sorted_by: by.clone(),
                                functions: funcs.clone(),
                            },
                        );
                    let summary = if is_interest_sort(&by) {
                        format!("{total} functions; top {} by interest (triage)", funcs.len())
                    } else {
                        format!("{total} functions; top {} by {by}", funcs.len())
                    };
                    ToolResult {
                        name,
                        ok: true,
                        data: serde_json::json!({
                            "path": parsed.path,
                            "total_functions": total,
                            "sorted_by": by,
                            "showing": funcs.len(),
                            "summary": summary,
                            "functions": funcs,
                            "interest_reasons": interest_reasons,
                        }),
                    }
                }
                Err(e) => ToolResult {
                    name,
                    ok: false,
                    data: serde_json::json!({ "error": e, "path": parsed.path }),
                },
            },
            Err(RizinErr::NotFound) => not_installed(&name, &parsed.path),
            Err(RizinErr::Other(e)) => ToolResult {
                name,
                ok: false,
                data: serde_json::json!({ "error": e, "path": parsed.path }),
            },
        }
    }
}

// ---- DecompileFunction ----------------------------------------------------

pub struct DecompileFunction;
impl DecompileFunction {
    pub fn new() -> Self {
        Self
    }
}
impl Default for DecompileFunction {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize)]
struct DecompileFunctionArgs {
    path: String,
    /// Function name (e.g. `sym.main`) or address (`0x401000`).
    function: String,
}

#[async_trait::async_trait]
impl Tool for DecompileFunction {
    fn name(&self) -> &'static str {
        "DecompileFunction"
    }
    fn description(&self) -> &'static str {
        "Decompile ONE function to C-ish pseudocode with rizin (`pdc`). Args: \
         path, and function (a name like `sym.main` or an address like \
         `0x401000` — get these from FunctionTable). Returns the decompiled \
         text. Pull only the functions you actually need (don't decompile the \
         whole binary into context)."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"path": "/abs/path/to/binary", "function": "sym.main"}"#
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: DecompileFunctionArgs = match serde_json::from_value(args.clone()) {
            Ok(p) => p,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({ "error": format!("invalid args: {e}"), "args_received": args }),
                }
            }
        };
        let name = self.name().to_string();
        if !rizin_target_ok(parsed.function.trim()) {
            return bad_target(&name, &parsed.function);
        }
        // Seek to the function, then pseudo-decompile. `@` applies the command
        // at the given address/symbol without a separate seek line.
        let cmd = format!("pdc @ {}", parsed.function.trim());
        match run_rizin(&cmd, &parsed.path).await {
            Ok(text) => {
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    ToolResult {
                        name,
                        ok: false,
                        data: serde_json::json!({
                            "error": format!("no output for function {:?} (wrong name/address?)", parsed.function),
                            "path": parsed.path,
                        }),
                    }
                } else {
                    // Surface the decompiled code in the dock's Binary viewer.
                    crate::binary_store::BinaryAnalysisStore::get()
                        .push_decompiled(
                            crate::binary_store::DecompiledFunction {
                                path: parsed.path.clone(),
                                name: parsed.function.clone(),
                                code: trimmed.to_string(),
                                backend: "rizin".to_string(),
                            },
                        );
                    ToolResult {
                        name,
                        ok: true,
                        data: serde_json::json!({
                            "path": parsed.path,
                            "function": parsed.function,
                            "summary": format!("decompiled {}", parsed.function),
                            "output": trimmed,
                        }),
                    }
                }
            }
            Err(RizinErr::NotFound) => not_installed(&name, &parsed.path),
            Err(RizinErr::Other(e)) => ToolResult {
                name,
                ok: false,
                data: serde_json::json!({ "error": e, "path": parsed.path }),
            },
        }
    }
}

// ---- FindRefs (cross-references) ------------------------------------------

/// One cross-reference, from rizin `axtj`/`axfj`. Defensive parse — any
/// missing field defaults so a rizin version that renames one doesn't break
/// the whole list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct XrefEntry {
    /// Address the reference originates from.
    pub from: u64,
    /// Reference kind as rizin reports it: CALL / CODE / DATA / STRING …
    pub kind: String,
    /// Name of the function that contains `from` (the *user* of the target).
    pub fcn_name: String,
    /// Disassembled instruction at `from`, when rizin provides it.
    pub opcode: String,
}

/// Marker line we inject between the two xref JSON arrays (`axtj` then `axfj`)
/// so a single rizin run yields both directions; we split stdout on it.
const XREF_SPLIT_MARKER: &str = "@@CN_XREF_SPLIT@@";

/// Parse a rizin `axtj`/`axfj` JSON array into [`XrefEntry`]s. Lenient:
/// empty/whitespace or a non-array yields an empty list rather than erroring
/// (a function with no refs legitimately prints `[]` or nothing).
pub fn parse_xrefs(json: &str) -> Vec<XrefEntry> {
    let trimmed = json.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    arr.iter()
        .map(|x| {
            let u = |k: &str| x.get(k).and_then(|n| n.as_u64()).unwrap_or(0);
            let s = |k: &str| {
                x.get(k)
                    .and_then(|n| n.as_str())
                    .unwrap_or("")
                    .to_string()
            };
            XrefEntry {
                from: u("from"),
                kind: {
                    let k = s("type");
                    if k.is_empty() { "REF".to_string() } else { k }
                },
                fcn_name: s("fcn_name"),
                opcode: s("opcode"),
            }
        })
        .collect()
}

pub struct FindRefs;
impl FindRefs {
    pub fn new() -> Self {
        Self
    }
}
impl Default for FindRefs {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize)]
struct FindRefsArgs {
    path: String,
    /// Function name (`sym.main`), address (`0x401000`), or any flag rizin
    /// can seek to.
    target: String,
    #[serde(default)]
    limit: Option<usize>,
}

#[async_trait::async_trait]
impl Tool for FindRefs {
    fn name(&self) -> &'static str {
        "FindRefs"
    }
    fn description(&self) -> &'static str {
        "Cross-references for a function/symbol/address in a binary (via rizin). \
         Returns `callers` (who references the target \u{2014} `axt`) and \
         `references_from` (what the target references \u{2014} `axf`), each with \
         the originating address, ref kind (CALL/CODE/DATA), and enclosing \
         function. This answers \"how is this used\" / \"what does it touch\". \
         Args: path, target (name like `sym.main` or address `0x401000` from \
         FunctionTable), optional limit (default 60)."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"path": "/abs/path/to/binary", "target": "sym.main", "limit": 60}"#
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: FindRefsArgs = match serde_json::from_value(args.clone()) {
            Ok(p) => p,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({ "error": format!("invalid args: {e}"), "args_received": args }),
                }
            }
        };
        let limit = parsed.limit.unwrap_or(60).min(500);
        let name = self.name().to_string();
        // The target goes into a `;`-chained rizin command, and rizin runs a
        // shell with `!`: only a plain symbol or address may get there.
        if !rizin_target_ok(parsed.target.trim()) {
            return bad_target(&name, &parsed.target);
        }
        // One rizin run: seek to the target, list refs-to, print a split
        // marker, list refs-from. `;`-chained so a single `-A` analysis
        // serves both directions.
        let cmd = format!(
            "s {};axtj;?e {};axfj",
            parsed.target.trim(), XREF_SPLIT_MARKER
        );
        match run_rizin(&cmd, &parsed.path).await {
            Ok(stdout) => {
                let (to_part, from_part) = match stdout.split_once(XREF_SPLIT_MARKER) {
                    Some((a, b)) => (a, b),
                    // No marker => rizin errored before reaching it (bad
                    // target/seek). Treat the whole thing as the to-list.
                    None => (stdout.as_str(), ""),
                };
                let mut callers = parse_xrefs(to_part);
                let mut refs_from = parse_xrefs(from_part);
                let total_callers = callers.len();
                let total_from = refs_from.len();
                callers.truncate(limit);
                refs_from.truncate(limit);
                ToolResult {
                    name,
                    ok: true,
                    data: serde_json::json!({
                        "path": parsed.path,
                        "target": parsed.target,
                        "caller_count": total_callers,
                        "reference_from_count": total_from,
                        "summary": format!(
                            "{} {} reference {}; {} touches {} target{}",
                            total_callers,
                            if total_callers == 1 { "site" } else { "sites" },
                            parsed.target,
                            parsed.target,
                            total_from,
                            if total_from == 1 { "" } else { "s" },
                        ),
                        "callers": callers,
                        "references_from": refs_from,
                    }),
                }
            }
            Err(RizinErr::NotFound) => not_installed(&name, &parsed.path),
            Err(RizinErr::Other(e)) => ToolResult {
                name,
                ok: false,
                data: serde_json::json!({ "error": e, "path": parsed.path }),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_AFLJ: &str = r#"[
        {"name":"sym.main","offset":4096,"size":120,"ninstrs":40,"nbbs":5,"cc":4,"indegree":1,"outdegree":7},
        {"name":"sym.helper","offset":4300,"size":40,"ninstrs":12,"nbbs":2,"cc":2,"indegree":9,"outdegree":1},
        {"name":"sym.big","offset":4500,"size":900,"ninstrs":300,"nbbs":40,"cc":30,"indegree":2,"outdegree":3}
    ]"#;

    #[test]
    fn only_a_symbol_or_address_can_reach_rizin() {
        for ok in ["main", "sym.imp.printf", "fcn.00401000", "0x401000", "entry0+0x10", "sym._ZN3foo3barEv", "$$"] {
            assert!(rizin_target_ok(ok), "{ok}");
        }
        for bad in ["", "main;!id", "main ; ! id", "!sh", "a|b", "a`id`", "a>out", "a b", "main\n!id", "x@y", &"a".repeat(257)] {
            assert!(!rizin_target_ok(bad), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn a_command_in_the_function_name_is_refused_before_rizin_runs() {
        for (tool, args) in [
            (Box::new(DecompileFunction::new()) as Box<dyn Tool>, serde_json::json!({"path": "/x.so", "function": "main;!touch /tmp/pwn"})),
            (Box::new(FindRefs::new()), serde_json::json!({"path": "/x.so", "target": "main;!touch /tmp/pwn"})),
        ] {
            let r = tool.run(args).await;
            assert!(!r.ok);
            assert!(r.data["error"].as_str().unwrap().contains("one function name"), "{}", r.data);
        }
    }

    #[tokio::test]
    async fn with_a_sandbox_rizin_runs_inside_it_on_the_mapped_path() {
        use crate::sandbox::docker::{with_container, ContainerOutput, ContainerShell};
        use std::sync::{Arc, Mutex};
        struct Box1 { root: std::path::PathBuf, ran: Mutex<Vec<String>> }
        #[async_trait::async_trait]
        impl ContainerShell for Box1 {
            async fn exec_in_container(&self, cmd: &str, _t: Duration) -> anyhow::Result<ContainerOutput> {
                self.ran.lock().unwrap().push(cmd.into());
                Ok(ContainerOutput { stdout: "[]".into(), stderr: String::new(), exit_code: Some(0), timed_out: false })
            }
            fn label(&self) -> String { "box".into() }
            fn mount(&self) -> Option<(std::path::PathBuf, String)> { Some((self.root.clone(), "/workspace".into())) }
        }
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("app.so"), b"\x7fELF").unwrap();
        let fake = Arc::new(Box1 { root: root.clone(), ran: Mutex::new(vec![]) });
        let path = root.join("app.so").to_string_lossy().into_owned();
        let out = with_container(fake.clone(), async move { run_rizin("aflj", &path).await }).await;
        assert!(matches!(out, Ok(ref s) if s == "[]"));
        assert_eq!(fake.ran.lock().unwrap()[0], "'rizin' '-A' '-q' '-c' 'aflj' '/workspace/app.so'");
    }

    #[test]
    fn parses_and_ranks_function_table() {
        let funcs = parse_aflj(SAMPLE_AFLJ).expect("parse aflj");
        assert_eq!(funcs.len(), 3);

        // by instrs ("lines") → big first.
        let mut by_instrs = funcs.clone();
        by_instrs.sort_by(|a, b| sort_key(b, "instrs").cmp(&sort_key(a, "instrs")));
        assert_eq!(by_instrs[0].name, "sym.big");

        // by callers ("called most often") → helper first (indegree 9).
        let mut by_callers = funcs.clone();
        by_callers.sort_by(|a, b| sort_key(b, "callers").cmp(&sort_key(a, "callers")));
        assert_eq!(by_callers[0].name, "sym.helper");

        // by callees (fan-out) → main first (outdegree 7).
        let mut by_callees = funcs;
        by_callees.sort_by(|a, b| sort_key(b, "callees").cmp(&sort_key(a, "callees")));
        assert_eq!(by_callees[0].name, "sym.main");
    }

    #[test]
    fn rejects_non_array_json() {
        assert!(parse_aflj("{\"not\":\"an array\"}").is_err());
        assert!(parse_aflj("not json at all").is_err());
    }

    const SAMPLE_AXTJ: &str = r#"[
        {"from":4096,"type":"CALL","opcode":"call sym.target","fcn_name":"sym.main"},
        {"from":4200,"type":"CODE","opcode":"jmp sym.target","fcn_name":"sym.helper"}
    ]"#;

    #[test]
    fn parses_xrefs_with_fields() {
        let refs = parse_xrefs(SAMPLE_AXTJ);
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].from, 4096);
        assert_eq!(refs[0].kind, "CALL");
        assert_eq!(refs[0].fcn_name, "sym.main");
        assert_eq!(refs[0].opcode, "call sym.target");
        assert_eq!(refs[1].kind, "CODE");
    }

    #[test]
    fn parse_xrefs_is_lenient() {
        // No refs (empty array), empty string, and garbage all yield [].
        assert!(parse_xrefs("[]").is_empty());
        assert!(parse_xrefs("   ").is_empty());
        assert!(parse_xrefs("not json").is_empty());
        assert!(parse_xrefs("{\"obj\":1}").is_empty());
    }

    #[test]
    fn missing_type_defaults_to_ref() {
        let refs = parse_xrefs(r#"[{"from":1,"fcn_name":"f"}]"#);
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].kind, "REF");
        assert_eq!(refs[0].opcode, "");
    }

    fn fe(name: &str, instrs: u64, complexity: u64, callers: u64, callees: u64) -> FunctionEntry {
        FunctionEntry {
            name: name.to_string(),
            addr: 0,
            size: instrs * 4,
            instrs,
            blocks: 1,
            complexity,
            callers,
            callees,
        }
    }

    #[test]
    fn name_suspicion_flags_capability_families() {
        assert!(name_suspicion("sym.aes_decrypt").contains(&"crypto"));
        assert!(name_suspicion("sym.do_connect").contains(&"network"));
        assert!(name_suspicion("sym.run_system").contains(&"exec"));
        assert!(name_suspicion("sym.IsDebuggerPresent").contains(&"anti-analysis"));
        // Plain name → no signals.
        assert!(name_suspicion("sym.add_two").is_empty());
    }

    #[test]
    fn interest_ranks_suspicious_above_plain() {
        // A small crypto routine should outrank a slightly bigger plain one
        // because the name signal adds a strong bump.
        let crypto = fe("sym.rc4_crypt", 20, 2, 1, 1);
        let plain = fe("sym.format_string", 40, 3, 1, 1);
        assert!(interest_score(&crypto).0 > interest_score(&plain).0);
        assert!(interest_score(&crypto).1.iter().any(|r| r == "crypto"));
    }

    #[test]
    fn interest_reasons_describe_structure() {
        let hub = fe("sym.dispatch", 300, 12, 9, 11);
        let (_score, reasons) = interest_score(&hub);
        assert!(reasons.iter().any(|r| r.starts_with("hot")));
        assert!(reasons.iter().any(|r| r.starts_with("complex")));
        assert!(reasons.iter().any(|r| r.starts_with("fan-out")));
        assert!(reasons.iter().any(|r| r.starts_with("large")));
    }

    #[test]
    fn is_interest_sort_matches_aliases() {
        assert!(is_interest_sort("interesting"));
        assert!(is_interest_sort("suspicious"));
        assert!(is_interest_sort("triage"));
        assert!(!is_interest_sort("callers"));
        assert!(!is_interest_sort("instrs"));
    }
}

//! The model already sees the raw error. This adds one `fix` line naming the
//! KIND of failure and the move that clears it, so "file not found" leads to
//! looking for the file rather than guessing another path, and a missing
//! program to looking for it rather than re-running the same command. Kinds that
//! retrying can't fix (permission, a taken port) say so, and the ones only the
//! user can clear point at marking the task blocked for them.

use crate::tools::ToolResult;

/// (what the error text contains, the fix). First match wins, so the most
/// specific kinds come first.
const KINDS: &[(&[&str], &str)] = &[
    (
        &["command not found", "is not recognized as an internal or external command", "is not recognized as the name of a cmdlet"],
        "The program isn't on PATH. EnsureTool looks for it in installed apps and WSL too; an install only happens if the user says yes on its card. Re-running the same command won't help.",
    ),
    (
        &["modulenotfounderror", "no module named", "cannot find module", "could not resolve dependency", "package not found"],
        "A dependency is missing. Check the project's manifest and lockfile for the exact name: if it's declared, install what's declared (`npm ci`). If it's new, run the install with the project's own package manager: the user sees a card and decides. Don't guess a name.",
    ),
    (
        &["address already in use", "eaddrinuse", "only one usage of each socket address"],
        "The port is taken. Find what holds it, or use another port. Don't stop a process you didn't start without asking.",
    ),
    (
        &["permission denied", "access is denied", "eacces", "eperm", "operation not permitted", "unauthorized access"],
        "A permission problem: retrying the same way won't work. Use a path you can write, close what holds the file, or, if it really needs the user's rights or credentials, mark the task blocked (TaskList block, who: user) and say exactly what they need to do.",
    ),
    (
        &["no such file or directory", "cannot find the path", "cannot find the file", "does not exist", "file not found", "path not found", "enoent"],
        "That path doesn't exist. Find the real one first (list the folder or search for the name), then retry with it. Don't guess another path.",
    ),
    (
        &["no space left on device", "disk full", "not enough space"],
        "The disk is full. Free space (build outputs, caches you created) or tell the user. Retrying won't help.",
    ),
    (
        &["rate limit", "too many requests", "429"],
        "Rate limited. Wait a little (Wait), then try once more, or use another source.",
    ),
    (
        &["invalid args", "missing field", "unknown field", "invalid type", "expected a", "is required"],
        "The call's arguments were wrong. Re-read the tool's parameters and fix the call; the same call will fail the same way.",
    ),
    (
        &["timed out", "timeout"],
        "It ran too long. Run it in the background, or narrow it (fewer files, a filter, a smaller input).",
    ),
];

/// The failure's text: the error, plus a command's stderr (a command that ran
/// and failed is `ok` to the tool layer but has a non-zero exit).
fn failure_text(r: &ToolResult) -> Option<String> {
    let exit_bad = r.data.get("exit_code").and_then(|c| c.as_i64()).is_some_and(|c| c != 0);
    if r.ok && !exit_bad {
        return None;
    }
    let text: String = ["error", "stderr"]
        .iter()
        .filter_map(|k| r.data.get(*k).and_then(|v| v.as_str()))
        .collect::<Vec<_>>()
        .join("\n")
        .to_lowercase();
    (!text.trim().is_empty()).then_some(text)
}

/// The fix for a failed result, if its kind is known.
pub(crate) fn fix_for(r: &ToolResult) -> Option<&'static str> {
    let text = failure_text(r)?;
    KINDS.iter().find(|(needles, _)| needles.iter().any(|n| text.contains(n))).map(|(_, fix)| *fix)
}

/// Add the `fix` line to a failed result (never overwrites one the tool set).
pub(crate) fn with_fix_hint(mut r: ToolResult) -> ToolResult {
    if let Some(fix) = fix_for(&r) {
        if let Some(o) = r.data.as_object_mut() {
            o.entry("fix").or_insert_with(|| fix.into());
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(data: serde_json::Value) -> ToolResult {
        ToolResult { name: "ShellExec".into(), ok: false, data }
    }

    #[test]
    fn each_kind_of_failure_gets_its_own_fix() {
        let fix = |d| fix_for(&failed(d)).unwrap_or("");
        assert!(fix(serde_json::json!({"error": "bash: cargo: command not found"})).contains("isn't on PATH"));
        assert!(fix(serde_json::json!({"error": "open src/mian.rs: No such file or directory"})).contains("doesn't exist"));
        assert!(fix(serde_json::json!({"error": "EACCES: permission denied"})).contains("who: user"));
        assert!(fix(serde_json::json!({"error": "listen EADDRINUSE: address already in use :::3000"})).contains("port"));
        assert!(fix(serde_json::json!({"error": "ModuleNotFoundError: No module named 'requests'"})).contains("dependency"));
    }

    #[test]
    fn a_command_that_ran_and_failed_is_read_from_stderr() {
        let r = ToolResult {
            name: "ShellExec".into(),
            ok: true,
            data: serde_json::json!({"exit_code": 1, "stderr": "'pnpm' is not recognized as an internal or external command"}),
        };
        assert!(with_fix_hint(r).data["fix"].as_str().unwrap().contains("isn't on PATH"));
    }

    #[test]
    fn success_and_unknown_failures_are_left_alone() {
        let ok = ToolResult { name: "FileRead".into(), ok: true, data: serde_json::json!({"content": "no such file or directory"}) };
        assert!(with_fix_hint(ok).data.get("fix").is_none());
        assert!(fix_for(&failed(serde_json::json!({"error": "something odd happened"}))).is_none());
        // A tool's own fix wins.
        let own = failed(serde_json::json!({"error": "permission denied", "fix": "use sudo -n"}));
        assert_eq!(with_fix_hint(own).data["fix"], "use sudo -n");
    }
}

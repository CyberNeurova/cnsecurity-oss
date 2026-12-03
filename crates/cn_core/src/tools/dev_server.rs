//! `DevServer` — run the project's dev servers where the user can see them: the same
//! list as the Web panel's Servers menu, not a job only this run knows about.

use super::{Tool, ToolResult};
use crate::dev_servers as servers;

pub struct DevServer;

/// Listing and reading logs change nothing.
pub(crate) fn is_change(args: &serde_json::Value) -> bool {
    !matches!(args.get("action").and_then(|v| v.as_str()), Some("list" | "logs"))
}

pub(crate) fn permission_summary(args: &serde_json::Value) -> String {
    let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("start");
    let name = args.get("name").and_then(|v| v.as_str()).unwrap_or("a server");
    match args.get("command").and_then(|v| v.as_str()) {
        Some(c) => format!("{action} dev server {name}: {c}"),
        None => format!("{action} dev server {name}"),
    }
}

fn fail(error: String) -> ToolResult {
    ToolResult { name: "DevServer".into(), ok: false, data: serde_json::json!({ "error": error }) }
}

fn ok(data: serde_json::Value) -> ToolResult {
    ToolResult { name: "DevServer".into(), ok: true, data }
}

fn project() -> String {
    crate::tool_cwd::current().unwrap_or_else(crate::tool_cwd::effective).to_string_lossy().to_string()
}

/// A subfolder of the project (`frontend`), as a workdir string.
fn in_folder(project: &str, folder: Option<&str>) -> String {
    if let Some(abs) = folder.map(str::trim).filter(|f| f.len() > 1) {
        if let Some(r) = crate::environment::parse(project) {
            if abs.starts_with('/') {
                let scheme_and_name = project.strip_suffix(r.workdir.as_str()).unwrap_or(project.trim_end_matches('/'));
                return format!("{}{}", scheme_and_name.trim_end_matches('/'), abs.trim_end_matches('/'));
            }
        } else if std::path::Path::new(abs).is_absolute() {
            return abs.to_string();
        }
    }
    match folder.map(|f| f.trim().trim_matches(['/', '\\'])).filter(|f| !f.is_empty() && *f != ".") {
        Some(f) if crate::environment::parse(project).is_some() => format!("{}/{f}", project.trim_end_matches('/')),
        Some(f) => std::path::Path::new(project).join(f).to_string_lossy().to_string(),
        None => project.to_string(),
    }
}

/// The server this call names: saved, then suggested by the project's files.
fn resolve(args: &serde_json::Value, project: &str) -> Result<servers::ServerDef, String> {
    let name = args.get("name").and_then(|v| v.as_str()).map(str::trim).unwrap_or("");
    if name.is_empty() {
        return Err("Say which server: `name` (see action list).".into());
    }
    let port = args.get("port").and_then(|v| v.as_u64()).and_then(|p| u16::try_from(p).ok());
    if let Some(command) = args.get("command").and_then(|v| v.as_str()) {
        let dir = in_folder(project, args.get("folder").and_then(|v| v.as_str()));
        return servers::add(name, command, port, &dir);
    }
    if let Some(found) = servers::list(project).into_iter().find(|s| s.def.name.eq_ignore_ascii_case(name)) {
        return Ok(found.def);
    }
    if let Some(d) = servers::detect(project).into_iter().find(|d| d.name.eq_ignore_ascii_case(name)) {
        return servers::add(&d.name, &d.command, port.or(d.port), &d.workdir);
    }
    Err(format!("No server called \"{name}\" here. Give a `command` to add it."))
}

#[async_trait::async_trait]
impl Tool for DevServer {
    fn name(&self) -> &'static str {
        "DevServer"
    }

    fn description(&self) -> &'static str {
        "The project's dev servers, shared with the user's Servers menu in the Web panel; use this rather than a background ShellExec for anything that keeps serving. They keep running after this turn. Actions: list (saved ones, plus `suggested` from the project's files); start {name, command?, port?, folder?} (a new `command` saves it); stop / restart / logs {name, lines?}. A started server returns its state and `url` once its port answers: list again to check, then open the url with the Browser tool to see your change."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"action": "start", "name": "web", "command": "npm run dev", "port": 5173, "folder": "frontend", "lines": 100}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let project = project();
        let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
        match action {
            "list" => ok(serde_json::json!({
                "servers": servers::list(&project),
                "suggested": servers::detect(&project),
            })),
            "start" | "restart" => match resolve(&args, &project) {
                Ok(def) => {
                    let done = if action == "start" {
                        servers::start(&def.id, "agent").await
                    } else {
                        servers::restart(&def.id, "agent").await
                    };
                    match done {
                        Ok(info) => ok(serde_json::json!({ "server": info })),
                        Err(e) => fail(e),
                    }
                }
                Err(e) => fail(e),
            },
            "stop" | "logs" => {
                let name = args.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let Some(found) = servers::list(&project).into_iter().find(|s| s.def.name.eq_ignore_ascii_case(name)) else {
                    return fail(format!("No server called \"{name}\" here (see action list)."));
                };
                if action == "stop" {
                    servers::stop(&found.def.id).await;
                    return ok(serde_json::json!({ "stopped": found.def.name }));
                }
                let lines = args.get("lines").and_then(|v| v.as_u64()).unwrap_or(100).min(500) as usize;
                ok(serde_json::json!({ "state": found.state, "logs": servers::logs(&found.def.id, lines) }))
            }
            other => fail(format!("Unknown action \"{other}\": use list, start, stop, restart or logs.")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::in_folder;

    #[test]
    fn a_folder_is_inside_the_project_unless_it_is_absolute() {
        let local = if cfg!(windows) { r"C:\w\proj" } else { "/w/proj" };
        assert!(in_folder(local, Some("frontend")).ends_with("frontend"));
        assert!(in_folder(local, Some("frontend")).starts_with(local));
        assert_eq!(in_folder(local, None), local);
        assert_eq!(in_folder(local, Some(".")), local);
        let abs = if cfg!(windows) { r"C:\w\proj\work\scratch" } else { "/w/proj/work/scratch" };
        assert_eq!(in_folder(local, Some(abs)), abs);
    }

    #[test]
    fn an_absolute_folder_in_an_environment_is_not_doubled() {
        let project = "wsl://Ubuntu/home/me/labs/demo";
        assert_eq!(in_folder(project, Some("work/scratch")), "wsl://Ubuntu/home/me/labs/demo/work/scratch");
        assert_eq!(
            in_folder(project, Some("/home/me/labs/demo/work/scratch")),
            "wsl://Ubuntu/home/me/labs/demo/work/scratch"
        );
        assert_eq!(in_folder(project, Some("/tmp/site/")), "wsl://Ubuntu/tmp/site");
    }
}

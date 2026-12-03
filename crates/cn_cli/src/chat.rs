//! `cnsecurity chat`: the interactive terminal app.
//!
//! Talk to the agent in a project; watch its run; answer its approval cards.
//! Every step still passes the engine's scope check and approval gate: this
//! only shows the cards and sends the person's answers.

use std::io::IsTerminal;

use anyhow::{bail, Result};
use serde_json::{json, Value};
use tokio::sync::mpsc::UnboundedReceiver;

use crate::remote::{enc, Api, Where};

#[derive(Debug, Default, PartialEq)]
pub struct ChatArgs {
    pub project: Option<String>,
    pub session: Option<String>,
    pub cloud: bool,
    pub target: Option<String>,
    pub scope: Option<String>,
    pub mode: Option<String>,
    pub run_mode: String,
    /// What a run is started with; `None` is the default model.
    pub model: Option<String>,
}

pub fn parse_chat_args(args: &[String]) -> Result<ChatArgs> {
    let mut a = ChatArgs { run_mode: "auto".into(), ..Default::default() };
    let mut i = 0;
    let value = |i: usize, name: &str| args.get(i).cloned().ok_or_else(|| anyhow::anyhow!("{name} needs a value"));
    while i < args.len() {
        match args[i].as_str() {
            "-p" | "--project" => { i += 1; a.project = Some(value(i, "--project")?); }
            "-s" | "--session" => { i += 1; a.session = Some(value(i, "--session")?); }
            "--target" => { i += 1; a.target = Some(value(i, "--target")?); }
            "--scope" => { i += 1; a.scope = Some(value(i, "--scope")?); }
            "--model" => { i += 1; a.model = Some(value(i, "--model")?); }
            "--mode" => { i += 1; a.mode = Some(value(i, "--mode")?); }
            "--run-mode" => {
                i += 1;
                a.run_mode = value(i, "--run-mode")?;
                // The terminal never offers bypass: the approval gate stays.
                if !["autonomous", "ask", "auto", "plan", "manual-edit"].contains(&a.run_mode.as_str()) {
                    bail!("--run-mode is autonomous, ask, auto, plan or manual-edit");
                }
            }
            "--cloud" => a.cloud = true,
            "--local" => a.cloud = false,
            other => bail!("unknown chat option {other:?} (see `cnsecurity chat --help`)"),
        }
        i += 1;
    }
    Ok(a)
}

pub const CHAT_HELP: &str = "\
cnsecurity chat — talk to the agent in a project

  cnsecurity chat [-p PROJECT] [-s SESSION] [--cloud] [--target URL] [--scope TEXT]
                  [--model NAME] [--mode security|research] [--run-mode autonomous|ask|auto|plan|manual-edit]

A new session uses the project's brief for its target and scope; --target
and --scope override it. With no scope anywhere, only the target is in scope.

Runs on this computer's engine (a running `cnsecurity serve`, else one it
starts), or on CN Security's servers with --cloud after `cnsecurity login`.

While the agent works, a line you type is a note for it. Approval cards ask
before anything risky runs: y allow, a always, n deny.

  /stop            stop the run          /findings   the project's findings
  /ask <question>  ask without stopping  /report     the latest report
  /sessions        this project's sessions; /open N continues one
  /brief           the project's targets, out of scope and instructions;
                   /brief set changes them
  /finding N       one finding in full (numbers from /findings)
  /model           the models you can use; /model NAME (or number) picks one
  /new             start a new session   /help, /quit
";

// ── output ───────────────────────────────────────────────────────────────────

pub(crate) struct Paint(pub(crate) bool);

impl Paint {
    /// No colour (for text that isn't printed as is).
    pub(crate) fn plain() -> Self {
        Paint(false)
    }
    pub(crate) fn new() -> Self {
        Paint(std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none())
    }
    pub(crate) fn c(&self, code: &str, s: &str) -> String {
        if self.0 { format!("\x1b[{code}m{s}\x1b[0m") } else { s.to_string() }
    }
    pub(crate) fn dim(&self, s: &str) -> String { self.c("2", s) }
    pub(crate) fn bold(&self, s: &str) -> String { self.c("1", s) }
    pub(crate) fn red(&self, s: &str) -> String { self.c("31", s) }
    pub(crate) fn green(&self, s: &str) -> String { self.c("32", s) }
    pub(crate) fn yellow(&self, s: &str) -> String { self.c("33", s) }
    pub(crate) fn cyan(&self, s: &str) -> String { self.c("36", s) }
}

/// What the person did at the keyboard.
#[derive(Debug, PartialEq)]
enum Input {
    Line(String),
    /// Ctrl-C (the line editor catches it in raw mode).
    Interrupt,
    /// Ctrl-D or the end of piped input.
    End,
}

type Printer = Box<dyn rustyline::ExternalPrinter + Send>;

/// While the line editor owns the terminal, output goes through it: printed
/// above the prompt, which stays at the bottom.
static PRINTER: std::sync::Mutex<Option<Printer>> = std::sync::Mutex::new(None);

fn say(s: String) {
    if let Ok(mut g) = PRINTER.lock() {
        if let Some(p) = g.as_mut() {
            if p.print(format!("{s}\n")).is_ok() {
                return;
            }
        }
    }
    println!("{s}");
}

macro_rules! out {
    () => { say(String::new()) };
    ($($t:tt)*) => { say(format!($($t)*)) };
}

/// The history file: `~/.cnsecurity/cli-history` (or under `$CN_HOME`).
fn history_path() -> Option<std::path::PathBuf> {
    std::env::var_os("CN_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::home_dir().map(|h| h.join(cn_security::identity().home_dir_name)))
        .map(|d| d.join("cli-history"))
}

static SAVED_TERMINAL: std::sync::Mutex<Option<crate::console::Saved>> = std::sync::Mutex::new(None);

/// Put the terminal back as it was: the editor's thread may still be inside
/// a read (in raw mode) when the CLI exits.
pub fn restore_terminal() {
    if let Ok(mut g) = PRINTER.lock() {
        *g = None;
    }
    if let Some(t) = SAVED_TERMINAL.lock().ok().and_then(|g| *g) {
        crate::console::restore(&t);
    }
}

/// The person's input, read on its own thread: with line editing and history
/// in a terminal, plain lines when piped.
fn keyboard() -> UnboundedReceiver<Input> {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        if let (Some(t), Ok(mut g)) = (crate::console::save(), SAVED_TERMINAL.lock()) {
            *g = Some(t);
        }
        let config = rustyline::Config::builder().max_history_size(1000).map(|b| b.auto_add_history(false).build());
        if let Ok(Ok(mut ed)) = config.map(rustyline::DefaultEditor::with_config) {
            let history = history_path();
            if let Some(h) = &history {
                let _ = ed.load_history(h);
            }
            if let Ok(p) = ed.create_external_printer() {
                if let Ok(mut g) = PRINTER.lock() {
                    *g = Some(Box::new(p));
                }
            }
            std::thread::spawn(move || loop {
                use rustyline::error::ReadlineError;
                let sent = match ed.readline("› ") {
                    Ok(line) => {
                        // Answers to cards (y, n) aren't worth recalling.
                        if line.trim().chars().count() > 1 {
                            let _ = ed.add_history_entry(line.as_str());
                            if let Some(h) = &history {
                                if ed.save_history(h).is_ok() {
                                    private(h);
                                }
                            }
                        }
                        tx.send(Input::Line(line))
                    }
                    Err(ReadlineError::Interrupted) => tx.send(Input::Interrupt),
                    Err(_) => {
                        let _ = tx.send(Input::End);
                        return;
                    }
                };
                if sent.is_err() {
                    return;
                }
            });
            return rx;
        }
    }
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut line = String::new();
        loop {
            line.clear();
            match stdin.read_line(&mut line) {
                Ok(0) | Err(_) => {
                    let _ = tx.send(Input::End);
                    return;
                }
                Ok(_) => {
                    if tx.send(Input::Line(line.trim_end_matches(['\n', '\r']).to_string())).is_err() {
                        return;
                    }
                }
            }
        }
    });
    rx
}

/// The history holds what the person typed: theirs alone to read.
fn private(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// At most `n` characters (never a byte slice: pitfall #1).
fn clip(s: &str, n: usize) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() <= n { one } else { format!("{}…", one.chars().take(n.saturating_sub(1)).collect::<String>()) }
}

/// Blocks the agent writes for the engine, not for people.
const MACHINE_TAGS: [&str; 7] = ["answer", "plan", "review", "diagnosis", "tool_use", "tool_call", "tool_result"];

/// The agent's text as people should read it (as the UI's `agentProse`):
/// without machine blocks, a block still open at the end, or the engine's
/// `RESULT: …` marker lines.
fn prose(text: &str) -> String {
    let mut out = text.to_string();
    for tag in MACHINE_TAGS {
        let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
        while let Some(a) = out.find(&open) {
            match out[a..].find(&close) {
                Some(b) => out.replace_range(a..a + b + close.len(), ""),
                None => out.truncate(a),
            }
        }
    }
    let lines: Vec<&str> = out
        .lines()
        .filter(|l| {
            let t = l.trim();
            !(t.starts_with("RESULT:") && t.split_whitespace().count() <= 2)
        })
        .collect();
    let mut joined = lines.join("\n");
    while joined.contains("\n\n\n") {
        joined = joined.replace("\n\n\n", "\n\n");
    }
    joined.trim().to_string()
}

/// `**bold**` and `` `code` `` within a line.
fn inline(p: &Paint, line: &str) -> String {
    let mut out = String::new();
    for (i, part) in line.split("**").enumerate() {
        // An odd count of `**`: the last one is literal.
        let bold = i % 2 == 1 && line.matches("**").count() % 2 == 0;
        let mut piece = String::new();
        for (j, bit) in part.split('`').enumerate() {
            let code = j % 2 == 1 && part.matches('`').count() % 2 == 0;
            piece.push_str(&if code { p.cyan(bit) } else if j % 2 == 1 { format!("`{bit}") } else { bit.to_string() });
        }
        out.push_str(&if bold { p.bold(&piece) } else if i % 2 == 1 && !bold { format!("**{piece}") } else { piece });
    }
    out
}

/// Markdown as the terminal can show it. Without colour, the text as written.
fn markdown(p: &Paint, text: &str) -> String {
    if !p.0 {
        return text.to_string();
    }
    let mut out = Vec::new();
    let mut fenced = false;
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            out.push(p.dim(&format!("    {line}")));
            continue;
        }
        let hashes = t.chars().take_while(|c| *c == '#').count();
        if (1..=6).contains(&hashes) && t[hashes..].starts_with(' ') {
            let title = t[hashes..].trim();
            out.push(if hashes <= 2 { p.c("1;36", title) } else { p.bold(title) });
        } else if let Some(rest) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
            let indent = " ".repeat(line.len() - t.len());
            out.push(format!("{indent}  • {}", inline(p, rest)));
        } else if let Some(rest) = t.strip_prefix("> ") {
            out.push(p.dim(&format!("│ {rest}")));
        } else if t.starts_with('|') && t.chars().all(|c| matches!(c, '|' | '-' | ':' | ' ')) {
            out.push(p.dim(line));
        } else {
            out.push(inline(p, line));
        }
    }
    out.join("\n")
}

/// The agent's words while a run streams them.
#[derive(Default)]
struct Said {
    /// Streamed words not printed yet: a paragraph once something else comes.
    text: String,
    /// The last paragraph printed, so a final answer that repeats it (the
    /// report streams in, then comes whole as the answer) isn't shown twice.
    last: String,
}

/// The same words, whatever the spacing.
fn same_words(a: &str, b: &str) -> bool {
    let words = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let (a, b) = (words(a), words(b));
    !a.is_empty() && !b.is_empty() && (a == b || a.contains(&b) || b.contains(&a))
}

/// One event as the lines to print, or none.
fn render(p: &Paint, ev: &Value, said: &mut Said) -> Vec<String> {
    let text = &mut said.text;
    let s = |k: &str| ev[k].as_str().unwrap_or("").to_string();
    let mut out = Vec::new();
    let kind = s("type");
    if kind == "delta" {
        text.push_str(&s("text"));
        return out;
    }
    if kind != "reply" && kind != "done" {
        let words = prose(text);
        text.clear();
        if !words.is_empty() {
            out.push(markdown(p, &words));
            said.last = words;
        }
    }
    match kind.as_str() {
        "phase" => out.push(p.dim(&format!("── {} ──", s("name")))),
        "title" => out.push(p.bold(&s("title"))),
        "goal" => {
            let (n, total) = (ev["index"].as_u64().unwrap_or(0) + 1, ev["total"].as_u64().unwrap_or(0));
            // Goals can be added as the run learns: a count only while it holds.
            let count = if n <= total { format!("  {}", p.dim(&format!("goal {n} of {total}"))) } else { String::new() };
            out.push(format!("{}{count}", p.bold(&format!("◆ {}", s("title")))));
        }
        "task_started" => out.push(format!("  • {}", s("title"))),
        "task_finished" if ev["ok"].as_bool() == Some(false) => out.push(p.yellow("    the task didn't finish")),
        "diagnosis" => out.push(p.dim(&format!("    {} → {}", clip(&s("cause"), 100), clip(&s("action"), 60)))),
        "tool_started" => {
            let what = ev["label"].as_str().filter(|l| !l.is_empty()).map(str::to_string).unwrap_or_else(|| s("name"));
            let on = ev["target"].as_str().map(|t| format!(" {}", clip(t, 70))).unwrap_or_default();
            out.push(p.dim(&format!("    ↳ {}{on}", clip(&what, 60))));
        }
        "tool_result" if ev["ok"].as_bool() == Some(false) => out.push(p.dim(&format!("      {} failed", s("name")))),
        "sub_agent" => out.push(p.dim(&format!("    [agent {}] {}: {}", ev["index"].as_u64().unwrap_or(0) + 1, clip(&s("label"), 50), s("phase")))),
        "approval" => {
            let tool = s("tool");
            if s("kind") == "question" {
                out.push(p.yellow(&format!("? {}", s("summary"))));
                let opts: Vec<String> = ev["options"].as_array().into_iter().flatten().filter_map(|o| o.as_str().map(str::to_string)).collect();
                for (i, o) in opts.iter().enumerate() {
                    out.push(format!("  {}. {o}", i + 1));
                }
                out.push(p.dim("  Type your answer (or a number)."));
            } else {
                out.push(p.yellow(&format!("⚠ Approval needed — {tool}: {}", s("summary"))));
                out.push(p.dim("  [y] allow   [a] always allow this   [n] deny"));
            }
        }
        "answered" => {
            let word = match s("outcome").as_str() {
                "allow" => p.green("allowed"),
                "allow_always" => p.green("allowed from now on"),
                "deny" => p.red("denied"),
                "answered" => p.green("answered"),
                "timeout" => p.yellow("no answer in time"),
                "stopped" => p.dim("closed: the run stopped"),
                other => other.to_string(),
            };
            out.push(format!("  {word}"));
        }
        "notice" => out.push(p.dim(&format!("  {}", s("message")))),
        "user_note" => out.push(p.dim(&format!("  note taken: {}", clip(&s("text"), 80)))),
        "aside" => out.push(format!("  {} {}\n  {}", p.cyan("Q:"), s("question"), s("answer"))),
        "error" => out.push(p.red(&format!("✗ {}", s("message")))),
        "done" => {
            let reply = s("reply");
            let reply = prose(if reply.trim().is_empty() { said.text.as_str() } else { reply.as_str() });
            said.text.clear();
            if !reply.trim().is_empty() && !same_words(&reply, &said.last) {
                out.push(String::new());
                out.push(markdown(p, reply.trim()));
            }
        }
        _ => {}
    }
    out
}

/// The answer to a card, from what the person typed. `None`: not an answer.
fn card_answer(kind: &str, options: &[String], line: &str) -> Option<Value> {
    let l = line.trim();
    if l.is_empty() {
        return None;
    }
    if kind == "question" {
        let pick = l.parse::<usize>().ok().and_then(|n| options.get(n.wrapping_sub(1))).cloned();
        return Some(json!({ "answer": pick.unwrap_or_else(|| l.to_string()) }));
    }
    match l.to_ascii_lowercase().as_str() {
        "y" | "yes" | "allow" => Some(json!({ "decision": "allow" })),
        "a" | "always" => Some(json!({ "decision": "allow_always" })),
        "n" | "no" | "deny" => Some(json!({ "decision": "deny" })),
        _ => None,
    }
}

// ── the session ──────────────────────────────────────────────────────────────

struct Chat {
    api: Api,
    p: Paint,
    project: String,
    session: Option<String>,
    args: ChatArgs,
    /// The last `/sessions` list, for `/open N`.
    listed: Vec<String>,
}

pub async fn chat(args: &[String]) -> Result<i32> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        out!("{}", CHAT_HELP.trim_end());
        return Ok(0);
    }
    let args = parse_chat_args(args)?;
    let p = Paint::new();
    let api = Api::connect(args.cloud).await?;
    let place = match &api.at {
        Where::Serve => "this computer (the running `cnsecurity serve`)".to_string(),
        Where::Inside => "this computer (runs stop when you quit)".to_string(),
        Where::Cloud { who } => format!("CN Security's servers, as {who}"),
    };
    out!("{} {}", p.bold("CN Security"), p.dim(&format!("· {place}")));
    let mut input = keyboard();
    let project = match args.project.clone() {
        Some(name) => ensure_project(&api, &p, &name).await?,
        None => match pick_project(&api, &p, &mut input).await? {
            Some(name) => name,
            None => return Ok(0),
        },
    };
    let mut c = Chat { api, p, project, session: None, args, listed: Vec::new() };
    if let Some(m) = c.args.model.take() {
        c.use_model(&m).await?;
    }
    out!("{}", c.p.dim(&format!("Project {} — type what you want done, /help for commands.", c.project)));
    c.waiting_elsewhere().await;
    if let Some(s) = c.args.session.clone() {
        if c.open_session(&s, &mut input).await? {
            return Ok(0);
        }
    }
    loop {
        let Some(line) = next_line(&mut input).await else { out!(); return Ok(0) };
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }
        if line == "/brief set" {
            if let Err(e) = c.set_brief(&mut input).await {
                out!("{}", c.p.red(&e.to_string()));
            }
            continue;
        }
        if let Some(target) = line.strip_prefix("/open ") {
            match c.open_session(target.trim(), &mut input).await {
                Ok(true) => return Ok(0),
                Ok(false) => {}
                Err(e) => out!("{}", readable(&c.p, &e)),
            }
            continue;
        }
        match c.command(&line).await {
            Ok(Some(true)) => return Ok(0),
            Ok(Some(false)) => continue,
            Ok(None) => {}
            Err(e) => {
                out!("{}", c.p.red(&e.to_string()));
                continue;
            }
        }
        match c.send(&line).await {
            Ok(run) => match c.follow(&run, &mut input).await {
                Ok(true) => return Ok(0),
                Ok(false) => {}
                Err(e) => out!("{}", readable(&c.p, &e)),
            },
            Err(e) => out!("{}", readable(&c.p, &e)),
        }
    }
}

/// An error as the person should read it here: the server's advice names the
/// app's Settings page, which the terminal has as `cnsecurity keys`.
fn readable(p: &Paint, e: &anyhow::Error) -> String {
    let msg = e.to_string();
    if msg.contains("Models & keys") {
        return format!("{}\n{}", p.red("No model key to run with."), p.dim("Connect one: cnsecurity models (or set CN_API_KEY)."));
    }
    p.red(&msg)
}

/// The next typed line; `None` at the end of input or on Ctrl-C (quit).
async fn next_line(input: &mut UnboundedReceiver<Input>) -> Option<String> {
    tokio::select! {
        l = input.recv() => match l { Some(Input::Line(l)) => Some(l), _ => None },
        _ = tokio::signal::ctrl_c() => None,
    }
}

/// The project by name, made when it doesn't exist yet.
async fn ensure_project(api: &Api, p: &Paint, name: &str) -> Result<String> {
    let v: Value = api.get("/v1/projects").await?;
    if v["projects"].as_array().into_iter().flatten().any(|x| x["name"] == name) {
        return Ok(name.to_string());
    }
    let made: Value = api.post("/v1/projects", json!({ "name": name })).await?;
    let name = made["project"]["name"].as_str().unwrap_or(name).to_string();
    out!("{}", p.dim(&format!("Made project {name}.")));
    Ok(name)
}

async fn pick_project(api: &Api, p: &Paint, input: &mut UnboundedReceiver<Input>) -> Result<Option<String>> {
    let v: Value = api.get("/v1/projects").await?;
    let list: Vec<String> = v["projects"].as_array().into_iter().flatten().filter_map(|x| x["name"].as_str().map(str::to_string)).collect();
    out!("Projects:");
    for (i, n) in list.iter().enumerate() {
        out!("  {}. {n}", i + 1);
    }
    out!("  {}", p.dim("or type a new project's name"));
    loop {
        let Some(line) = next_line(input).await else { return Ok(None) };
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        if let Some(n) = l.parse::<usize>().ok().filter(|n| *n >= 1 && *n <= list.len()) {
            return Ok(Some(list[n - 1].clone()));
        }
        if list.iter().any(|x| x == l) {
            return Ok(Some(l.to_string()));
        }
        let made: Value = api.post("/v1/projects", json!({ "name": l })).await?;
        let name = made["project"]["name"].as_str().unwrap_or(l).to_string();
        out!("{}", p.dim(&format!("Made project {name}.")));
        return Ok(Some(name));
    }
}

impl Chat {
    fn proj(&self, rest: &str) -> String {
        format!("/v1/projects/{}{rest}", enc(&self.project))
    }

    /// The model for the runs started from here.
    async fn use_model(&mut self, which: &str) -> Result<()> {
        let v: Value = self.api.get("/v1/models").await?;
        let list = crate::models::choices(&v);
        let (key, name, _) = list[crate::models::pick(&list, which)?].clone();
        out!("{}", self.p.dim(&format!("Model: {name}. Your next message uses it.")));
        self.args.model = key;
        Ok(())
    }

    /// A slash command. `Some(true)`: quit; `Some(false)`: handled; `None`: not one.
    async fn command(&mut self, line: &str) -> Result<Option<bool>> {
        let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
        match cmd {
            "/quit" | "/exit" => Ok(Some(true)),
            "/help" => { out!("{}", CHAT_HELP.trim_end()); Ok(Some(false)) }
            "/new" => {
                self.session = None;
                out!("{}", self.p.dim("Your next message starts a new session."));
                Ok(Some(false))
            }
            "/sessions" => {
                let v: Value = self.api.get(&self.proj("/sessions")).await?;
                self.listed.clear();
                let list = v["sessions"].as_array().cloned().unwrap_or_default();
                if list.is_empty() {
                    out!("{}", self.p.dim("No sessions yet: your next message starts one."));
                }
                for (i, s) in list.iter().enumerate() {
                    self.listed.push(s["id"].as_str().unwrap_or("").to_string());
                    out!("  {:>2}. {}  {}", i + 1, s["title"].as_str().unwrap_or(""), self.p.dim(&session_state(s)));
                }
                if !list.is_empty() {
                    out!("{}", self.p.dim("  /open N continues one."));
                }
                Ok(Some(false))
            }
            "/findings" => { print_findings(&self.api, &self.p, &self.project).await?; Ok(Some(false)) }
            "/finding" => {
                let n = rest.trim().parse::<usize>().map_err(|_| anyhow::anyhow!("/finding N, with N from /findings"))?;
                print_finding(&self.api, &self.p, &self.project, n).await?;
                Ok(Some(false))
            }
            "/brief" => {
                let v: Value = self.api.get(&self.proj("/brief")).await?;
                out!("{}", brief_text(&self.p, &v["brief"]));
                out!("{}", self.p.dim("/brief set changes it."));
                Ok(Some(false))
            }
            "/model" | "/models" => {
                if rest.trim().is_empty() {
                    let v: Value = self.api.get("/v1/models").await?;
                    let list = crate::models::choices(&v);
                    for l in crate::models::list_lines(&self.p, &list) {
                        out!("{l}");
                    }
                    out!("{}", self.p.dim("/model NAME (or number) picks one. Connect more: cnsecurity models"));
                } else {
                    self.use_model(rest).await?;
                }
                Ok(Some(false))
            }
            "/report" => {
                out!("{}", markdown(&self.p, &self.api.text(&self.proj("/report")).await?));
                Ok(Some(false))
            }
            "/stop" | "/ask" => {
                out!("{}", self.p.dim(&format!("{cmd} works while the agent is running.")));
                Ok(Some(false))
            }
            c if c.starts_with('/') => {
                out!("{}", self.p.dim("Unknown command: /help lists them."));
                Ok(Some(false))
            }
            _ => Ok(None),
        }
    }

    /// The person's message: a new session, or the next turn of this one. The run's id.
    async fn send(&mut self, request: &str) -> Result<String> {
        let started: Value = match &self.session {
            Some(s) => self.api.post(&self.proj(&format!("/sessions/{}/turns", enc(s))), json!({ "request": request, "model": self.args.model })).await?,
            None => {
                let brief: Value = self.api.get(&self.proj("/brief")).await.unwrap_or(Value::Null);
                let target = self
                    .args
                    .target
                    .clone()
                    .or_else(|| brief["target"].as_str().map(str::to_string))
                    .filter(|t| !t.trim().is_empty());
                let Some(target) = target else {
                    bail!("This project has no target yet: start again with --target <url, host or path>, or set it in the project's brief.");
                };
                // The narrowest scope when none is given: the target alone.
                let scope = self
                    .args
                    .scope
                    .clone()
                    .or_else(|| brief["scope"].as_str().map(str::to_string))
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("Only {target}."));
                self.api
                    .post(
                        &self.proj("/sessions"),
                        json!({
                            "request": request,
                            "target": target,
                            "scope": scope,
                            "mode": self.args.mode,
                            "profile": null,
                            "run_mode": self.args.run_mode,
                            "model": self.args.model,
                            "time_limit_secs": null,
                        }),
                    )
                    .await?
            }
        };
        if let Some(id) = started["session"]["id"].as_str() {
            if self.session.is_none() {
                out!("{}", self.p.dim(&format!("Session {} — {}", id, started["session"]["title"].as_str().unwrap_or(""))));
            }
            self.session = Some(id.to_string());
        }
        started["run"].as_str().map(str::to_string).ok_or_else(|| anyhow::anyhow!("the server didn't start a run"))
    }

    /// Continue a session (by its number in the last `/sessions` list, or its
    /// id): its turns so far, the last answer, and its run if one is going.
    /// `true` when the person asked to quit while following it.
    async fn open_session(&mut self, which: &str, input: &mut UnboundedReceiver<Input>) -> Result<bool> {
        let id = match which.parse::<usize>() {
            Ok(n) if n >= 1 && n <= self.listed.len() => self.listed[n - 1].clone(),
            Ok(_) if self.listed.is_empty() => bail!("/sessions first, then /open N"),
            Ok(_) => bail!("no session {which} in the list"),
            Err(_) => which.to_string(),
        };
        let v: Value = self.api.get(&self.proj(&format!("/sessions/{}", enc(&id)))).await?;
        self.session = Some(id.clone());
        out!("{}", self.p.bold(&format!("Session: {}", v["title"].as_str().unwrap_or(&id))));
        let turns = v["turns"].as_array().cloned().unwrap_or_default();
        for t in &turns {
            let asked = clip(t["request"].as_str().unwrap_or(""), 100);
            let asked = if asked.is_empty() { self.p.dim("(the session's first run)") } else { asked };
            out!("{} {asked}  {}", self.p.cyan("›"), self.p.dim(t["status"].as_str().unwrap_or("")));
        }
        let Some(last) = turns.last() else { return Ok(false) };
        let run = last["run"].as_str().unwrap_or("").to_string();
        if last["status"] == "running" {
            return self.follow(&run, input).await;
        }
        // The last answer, to pick up from.
        let events: Value = self.api.get(&self.proj(&format!("/runs/{}/events", enc(&run)))).await.unwrap_or(Value::Null);
        if let Some(reply) = events["events"].as_array().into_iter().flatten().rev().find(|e| e["type"] == "done").and_then(|e| e["reply"].as_str()) {
            out!();
            out!("{}", markdown(&self.p, &prose(reply)));
        }
        out!("{}", self.p.dim("Your next message continues this session."));
        Ok(false)
    }

    /// Runs elsewhere that wait for the person (a card to answer).
    async fn waiting_elsewhere(&self) {
        let Ok(v) = self.api.get::<Value>("/v1/sessions").await else { return };
        let waiting: Vec<&Value> = v["sessions"].as_array().into_iter().flatten().filter(|s| s["waiting"].as_u64().unwrap_or(0) > 0).collect();
        if waiting.is_empty() {
            return;
        }
        out!("{}", self.p.yellow(&format!("{} waiting for you:", if waiting.len() == 1 { "1 session is".to_string() } else { format!("{} sessions are", waiting.len()) })));
        for s in waiting {
            out!("  {} / {}  {}", s["project"].as_str().unwrap_or(""), s["title"].as_str().unwrap_or(""), self.p.dim(&format!("-p {} -s {}", s["project"].as_str().unwrap_or(""), s["id"].as_str().unwrap_or(""))));
        }
    }

    /// Change the project's brief, one part at a time; Enter keeps a part.
    async fn set_brief(&mut self, input: &mut UnboundedReceiver<Input>) -> Result<()> {
        let v: Value = self.api.get(&self.proj("/brief")).await?;
        let b = &v["brief"];
        let list = |k: &str| b[k].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect::<Vec<_>>();
        let (mut targets, mut out_of_scope, mut instructions) = (list("targets"), list("out_of_scope"), b["instructions"].as_str().unwrap_or("").to_string());
        let ask = |what: &str, now: &str| out!("{} {}", self.p.bold(what), self.p.dim(&format!("(now: {}; Enter keeps it, - clears it)", if now.is_empty() { "none" } else { now })));
        let split = |l: &str| l.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect::<Vec<_>>();
        ask("Targets, comma-separated:", &targets.join(", "));
        let Some(l) = next_line(input).await else { return Ok(()) };
        match l.trim() { "" => {}, "-" => targets.clear(), l => targets = split(l) }
        ask("Out of scope, comma-separated:", &out_of_scope.join(", "));
        let Some(l) = next_line(input).await else { return Ok(()) };
        match l.trim() { "" => {}, "-" => out_of_scope.clear(), l => out_of_scope = split(l) }
        ask("Instructions (one line):", &clip(&instructions, 60));
        let Some(l) = next_line(input).await else { return Ok(()) };
        match l.trim() { "" => {}, "-" => instructions.clear(), l => instructions = l.to_string() }
        let v: Value = self
            .api
            .put(&self.proj("/brief"), json!({ "targets": targets, "out_of_scope": out_of_scope, "instructions": instructions }))
            .await?;
        out!("{}", brief_text(&self.p, &v["brief"]));
        out!("{}", self.p.green("Saved. New sessions use it."));
        Ok(())
    }

    /// Ctrl-C during a run: the first stops it, the second quits (`true`).
    async fn interrupt(&self, run: &str, stopping: &mut bool) -> bool {
        if *stopping {
            return true;
        }
        *stopping = true;
        match self.api.post::<Value>(&format!("/v1/jobs/{}/cancel", enc(run)), json!({})).await {
            Ok(_) => out!("{}", self.p.dim("Stopping the run… (Ctrl-C again quits)")),
            Err(e) => out!("{}", self.p.red(&e.to_string())),
        }
        false
    }

    /// Input has ended (a piped message) and a card waits: nobody can answer
    /// it, so an approval is refused and a question stops the run. Never an allow.
    async fn no_one_to_answer(&self, run: &str, card: &Option<(String, String, Vec<String>)>) {
        let Some((id, kind, _)) = card else { return };
        let r = if kind == "question" {
            out!("{}", self.p.yellow("  No one to answer (input ended): stopping the run."));
            self.api.post::<Value>(&format!("/v1/jobs/{}/cancel", enc(run)), json!({})).await
        } else {
            out!("{}", self.p.yellow("  No one to answer (input ended): refused."));
            let path = self.proj(&format!("/runs/{}/approvals/{}", enc(run), enc(id)));
            self.api.post::<Value>(&path, json!({ "decision": "deny" })).await
        };
        if let Err(e) = r {
            out!("{}", self.p.red(&e.to_string()));
        }
    }

    /// Show a run as it goes, taking notes, cards and commands, until it ends.
    /// `true` when the person asked to quit.
    async fn follow(&mut self, run: &str, input: &mut UnboundedReceiver<Input>) -> Result<bool> {
        let session = self.session.as_ref().map(|s| self.proj(&format!("/sessions/{}", enc(s))));
        let mut events = crate::remote::RunStream::open(&self.api, run, session).await?;
        out!("{}", self.p.dim("Working… type to add a note, /stop to stop, /ask to ask a question."));
        let mut said = Said::default();
        // The card waiting for the person: id, kind, options.
        let mut card: Option<(String, String, Vec<String>)> = None;
        // Input ended (a piped message): keep showing the run to its end.
        let mut typing = true;
        // Ctrl-C once stops the run; twice quits.
        let mut stopping = false;
        // /quit while this CLI's own engine runs: asked once, then done.
        let mut warned = false;
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    if self.interrupt(run, &mut stopping).await {
                        return Ok(true);
                    }
                }
                ev = events.next() => {
                    let Some(ev) = ev else {
                        out!("{}", self.p.dim("(the run's events stopped: /sessions shows where it stands)"));
                        return Ok(false);
                    };
                    match ev["type"].as_str() {
                        Some("approval") => {
                            let opts = ev["options"].as_array().into_iter().flatten().filter_map(|o| o.as_str().map(str::to_string)).collect();
                            card = Some((ev["id"].as_str().unwrap_or("").to_string(), ev["kind"].as_str().unwrap_or("approval").to_string(), opts));
                        }
                        Some("answered") if card.as_ref().is_some_and(|c| Some(c.0.as_str()) == ev["id"].as_str()) => card = None,
                        _ => {}
                    }
                    for line in render(&self.p, &ev, &mut said) {
                        out!("{line}");
                    }
                    if card.is_some() && ev["type"] == "approval" {
                        if !typing {
                            self.no_one_to_answer(run, &card).await;
                        }
                    }
                    if matches!(ev["type"].as_str(), Some("done") | Some("error")) {
                        return Ok(false);
                    }
                }
                line = input.recv(), if typing => {
                    let line = match line {
                        Some(Input::Line(l)) => l,
                        Some(Input::Interrupt) => {
                            if self.interrupt(run, &mut stopping).await {
                                return Ok(true);
                            }
                            continue;
                        }
                        Some(Input::End) | None => {
                            typing = false;
                            self.no_one_to_answer(run, &card).await;
                            continue;
                        }
                    };
                    let line = line.trim().to_string();
                    if line.is_empty() { continue; }
                    if let Some((id, kind, opts)) = card.clone() {
                        if !line.starts_with('/') {
                            match card_answer(&kind, &opts, &line) {
                                Some(body) => {
                                    let path = self.proj(&format!("/runs/{}/approvals/{}", enc(run), enc(&id)));
                                    if let Err(e) = self.api.post::<Value>(&path, body).await { out!("{}", self.p.red(&e.to_string())); }
                                }
                                None => out!("{}", self.p.dim("  y allow · a always · n deny")),
                            }
                            continue;
                        }
                    }
                    let (cmd, rest) = line.split_once(' ').unwrap_or((line.as_str(), ""));
                    let r = match cmd {
                        "/stop" => self.api.post::<Value>(&format!("/v1/jobs/{}/cancel", enc(run)), json!({})).await.map(|_| out!("{}", self.p.dim("Stopping…"))),
                        "/ask" if !rest.trim().is_empty() => self
                            .api
                            .post::<Value>(&self.proj(&format!("/runs/{}/ask", enc(run))), json!({ "question": rest.trim() }))
                            .await
                            .map(|v| out!("  {} {}", self.p.cyan("A:"), v["answer"].as_str().unwrap_or(""))),
                        "/quit" | "/exit" => {
                            if self.api.at == Where::Inside && !warned {
                                warned = true;
                                out!("{}", self.p.yellow("Quitting stops this run: the engine runs inside this CLI. /quit again to quit anyway."));
                                Ok(())
                            } else {
                                if self.api.at != Where::Inside {
                                    let session = self.session.clone().unwrap_or_default();
                                    out!("{}", self.p.dim(&format!("The run keeps going. Back to it: cnsecurity chat -p {} -s {session}{}", self.project, if self.args.cloud { " --cloud" } else { "" })));
                                }
                                return Ok(true);
                            }
                        }
                        c if c.starts_with('/') => match self.command(&line).await { Ok(_) => Ok(()), Err(e) => Err(e) },
                        _ => self
                            .api
                            .post::<Value>(&self.proj(&format!("/runs/{}/notes", enc(run))), json!({ "text": line }))
                            .await
                            .map(|_| ()),
                    };
                    if let Err(e) = r { out!("{}", self.p.red(&e.to_string())); }
                }
            }
        }
    }
}

// ── one-shot commands ────────────────────────────────────────────────────────

/// A project's brief as lines.
fn brief_text(p: &Paint, b: &Value) -> String {
    let list = |k: &str| {
        let v: Vec<String> = b[k].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect();
        if v.is_empty() { p.dim("none") } else { v.join(", ") }
    };
    let instructions = b["instructions"].as_str().filter(|s| !s.trim().is_empty()).map(str::to_string).unwrap_or_else(|| p.dim("none"));
    let mut out = format!("{} {}\n{} {}\n{} {}", p.bold("Targets:"), list("targets"), p.bold("Out of scope:"), list("out_of_scope"), p.bold("Instructions:"), instructions);
    if let Some(name) = b["program"]["name"].as_str() {
        out.push_str(&format!("\n{} {name}", p.bold("Program:")));
    }
    out
}

/// One finding in full: what, where, the proof and the fix.
async fn print_finding(api: &Api, p: &Paint, project: &str, n: usize) -> Result<()> {
    let v: Value = api.get(&format!("/v1/projects/{}/findings", enc(project))).await?;
    let list = v["findings"].as_array().cloned().unwrap_or_default();
    let f = n.checked_sub(1).and_then(|i| list.get(i)).ok_or_else(|| anyhow::anyhow!("no finding {n} (there are {})", list.len()))?;
    out!("{}", finding_text(p, f));
    Ok(())
}

fn finding_text(p: &Paint, f: &Value) -> String {
    let s = |k: &str| f[k].as_str().unwrap_or("").trim().to_string();
    let mut md = format!("## {}\n", if s("title").is_empty() { "(untitled)".into() } else { s("title") });
    let facts: Vec<String> = [("Severity", "severity"), ("State", "state"), ("Category", "category"), ("Target", "target")]
        .iter()
        .filter(|(_, k)| !s(k).is_empty())
        .map(|(label, k)| format!("**{label}:** {}", s(k)))
        .collect();
    md.push_str(&facts.join("  \n"));
    for (label, k, code) in [("What it is", "description", false), ("Proof", "poc", true), ("Evidence", "evidence", true), ("Impact", "business_impact", false), ("Fix", "remediation", false)] {
        if !s(k).is_empty() {
            md.push_str(&format!("\n\n### {label}\n"));
            md.push_str(&if code && !s(k).contains("```") { format!("```\n{}\n```", s(k)) } else { s(k) });
        }
    }
    markdown(p, &md)
}

/// A session's state in a few words: running (doing what), waiting, done…
fn session_state(s: &Value) -> String {
    let status = s["status"].as_str().unwrap_or("");
    let waiting = s["waiting"].as_u64().unwrap_or(0);
    let mut out = status.to_string();
    if let Some(doing) = s["busy"]["doing"].as_str() {
        out = format!("{out}: {}", clip(doing, 40));
    }
    if waiting > 0 {
        out = format!("{out} · {waiting} waiting for you");
    }
    out
}

async fn print_findings(api: &Api, p: &Paint, project: &str) -> Result<()> {
    let v: Value = api.get(&format!("/v1/projects/{}/findings", enc(project))).await?;
    let list = v["findings"].as_array().cloned().unwrap_or_default();
    if list.is_empty() {
        out!("{}", p.dim("No findings yet."));
    }
    for (i, f) in list.iter().enumerate() {
        let sev = f["severity"].as_str().unwrap_or("info").to_ascii_lowercase();
        let tag = format!("{:<8}", sev);
        let tag = match sev.as_str() {
            "critical" | "high" => p.red(&tag),
            "medium" => p.yellow(&tag),
            _ => p.dim(&tag),
        };
        out!("{:>3}. {tag} {}  {}", i + 1, f["title"].as_str().unwrap_or("(untitled)"), p.dim(&clip(f["target"].as_str().unwrap_or(""), 60)));
    }
    if !list.is_empty() {
        out!("{}", p.dim("     /finding N shows one in full."));
    }
    Ok(())
}

/// `projects`, `findings`, `report`: for scripts as well as people (`--json`).
pub async fn one_shot(cmd: &str, args: &[String]) -> Result<i32> {
    let mut cloud = false;
    let mut json_out = false;
    let mut project = None;
    let mut run = None;
    let mut number: Option<usize> = None;
    let (mut targets, mut outs, mut instructions): (Vec<String>, Vec<String>, Option<String>) = (Vec::new(), Vec::new(), None);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cloud" => cloud = true,
            "--json" => json_out = true,
            "-p" | "--project" => { i += 1; project = args.get(i).cloned(); }
            "--run" => { i += 1; run = args.get(i).cloned(); }
            "--target" if cmd == "brief" => { i += 1; targets.extend(args.get(i).cloned()); }
            "--out-of-scope" if cmd == "brief" => { i += 1; outs.extend(args.get(i).cloned()); }
            "--instructions" if cmd == "brief" => { i += 1; instructions = args.get(i).cloned(); }
            n if cmd == "findings" && n.parse::<usize>().is_ok() => number = n.parse().ok(),
            "-h" | "--help" => {
                match cmd {
                    "brief" => out!("cnsecurity brief -p PROJECT [--target T]... [--out-of-scope X]... [--instructions TEXT] [--cloud] [--json]\n  With no changes, shows it. --target / --out-of-scope replace that list (repeat them for several)."),
                    "findings" => out!("cnsecurity findings -p PROJECT [N] [--cloud] [--json]   (N: one finding in full)"),
                    _ => out!("cnsecurity {cmd} [-p PROJECT] [--run RUN] [--cloud] [--json]"),
                }
                return Ok(0);
            }
            other => bail!("unknown {cmd} option {other:?}"),
        }
        i += 1;
    }
    let api = Api::connect(cloud).await?;
    let p = Paint::new();
    let need = || project.clone().ok_or_else(|| anyhow::anyhow!("{cmd} needs -p PROJECT"));
    match cmd {
        "projects" => {
            let v: Value = api.get("/v1/projects").await?;
            if json_out {
                out!("{}", serde_json::to_string_pretty(&v["projects"])?);
            } else {
                for x in v["projects"].as_array().into_iter().flatten() {
                    out!("{}  {}", x["name"].as_str().unwrap_or(""), p.dim(&match x["sessions"].as_u64().unwrap_or(0) { 1 => "1 session".to_string(), n => format!("{n} sessions") }));
                }
            }
        }
        "sessions" | "status" => {
            let v: Value = match &project {
                Some(x) => api.get(&format!("/v1/projects/{}/sessions", enc(x))).await?,
                None => api.get("/v1/sessions").await?,
            };
            let mut list = v["sessions"].as_array().cloned().unwrap_or_default();
            // status: only what's going or waiting for the person.
            if cmd == "status" {
                list.retain(|s| s["status"] == "running" || s["waiting"].as_u64().unwrap_or(0) > 0);
            }
            if json_out {
                out!("{}", serde_json::to_string_pretty(&list)?);
            } else if list.is_empty() {
                out!("{}", p.dim(if cmd == "status" { "Nothing running, nothing waiting for you." } else { "No sessions." }));
            } else {
                for s in &list {
                    let at = s["project"].as_str().or(project.as_deref()).unwrap_or("");
                    let state = session_state(s);
                    let state = if s["waiting"].as_u64().unwrap_or(0) > 0 { p.yellow(&state) } else { p.dim(&state) };
                    out!("{at} / {}  {state}", s["title"].as_str().unwrap_or(""));
                    out!("  {}", p.dim(&format!("cnsecurity chat -p {at} -s {}{}", s["id"].as_str().unwrap_or(""), if cloud { " --cloud" } else { "" })));
                }
            }
        }
        "brief" => {
            let project = need()?;
            let path = format!("/v1/projects/{}/brief", enc(&project));
            let mut v: Value = api.get(&path).await?;
            if !targets.is_empty() || !outs.is_empty() || instructions.is_some() {
                let b = &v["brief"];
                let keep = |k: &str| b[k].clone();
                let body = json!({
                    "targets": if targets.is_empty() { keep("targets") } else { json!(targets) },
                    "out_of_scope": if outs.is_empty() { keep("out_of_scope") } else { json!(outs) },
                    "instructions": instructions.map(Value::from).unwrap_or_else(|| keep("instructions")),
                });
                v = json!({ "brief": api.put::<Value>(&path, body).await? ["brief"] });
            }
            if json_out {
                out!("{}", serde_json::to_string_pretty(&v["brief"])?);
            } else {
                out!("{}", brief_text(&p, &v["brief"]));
            }
        }
        "findings" if number.is_some() => {
            let project = need()?;
            let n = number.unwrap_or(1);
            if json_out {
                let v: Value = api.get(&format!("/v1/projects/{}/findings", enc(&project))).await?;
                let f = v["findings"].as_array().and_then(|l| n.checked_sub(1).and_then(|i| l.get(i))).cloned().ok_or_else(|| anyhow::anyhow!("no finding {n}"))?;
                out!("{}", serde_json::to_string_pretty(&f)?);
            } else {
                print_finding(&api, &p, &project, n).await?;
            }
        }
        "findings" => {
            let project = need()?;
            if json_out {
                let v: Value = api.get(&format!("/v1/projects/{}/findings", enc(&project))).await?;
                out!("{}", serde_json::to_string_pretty(&v["findings"])?);
            } else {
                print_findings(&api, &p, &project).await?;
            }
        }
        "report" => {
            let project = need()?;
            let q = run.map(|r| format!("?path={}", enc(&r))).unwrap_or_default();
            out!("{}", api.text(&format!("/v1/projects/{}/report{q}", enc(&project))).await?);
        }
        _ => bail!("unknown command {cmd}"),
    }
    Ok(0)
}

/// `login`, `logout`, `whoami`: the CyberNeurova account for `--cloud`.
pub async fn account(cmd: &str) -> Result<i32> {
    let cfg = crate::remote::cloud_config();
    match cmd {
        "login" => {
            let a = cn_web::cloud_account::login(&cfg, |url| {
                out!("Sign in to CyberNeurova in your browser. If it didn't open, open this address:\n  {url}");
                crate::open_browser(url);
            })
            .await
            .map_err(anyhow::Error::msg)?;
            out!("Signed in as {}.", a.name.or(a.email).unwrap_or_else(|| "your account".into()));
        }
        "logout" => {
            let n = cn_web::cloud_account::logout(&cfg).await;
            out!("{}", if n == 0 { "Nobody was signed in." } else { "Signed out on this computer." });
        }
        _ => match cn_web::cloud_account::account(&cfg) {
            Some(a) => out!("{}{}{}", a.name.clone().unwrap_or_default(), a.email.map(|e| format!(" <{e}>")).unwrap_or_default(), a.tier.map(|t| format!(" · {t}")).unwrap_or_default()),
            None => {
                out!("Not signed in (cnsecurity login).");
                return Ok(1);
            }
        },
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_options() {
        let a = parse_chat_args(&["-p".into(), "shop".into(), "--cloud".into(), "--run-mode".into(), "ask".into()]).unwrap();
        assert_eq!((a.project.as_deref(), a.cloud, a.run_mode.as_str()), (Some("shop"), true, "ask"));
        assert_eq!(parse_chat_args(&[]).unwrap().run_mode, "auto");
        assert!(parse_chat_args(&["--run-mode".into(), "bypass".into()]).is_err(), "the terminal never offers bypass");
        assert!(parse_chat_args(&["--wat".into()]).is_err());
    }

    #[test]
    fn card_answers() {
        assert_eq!(card_answer("approval", &[], "y"), Some(json!({"decision":"allow"})));
        assert_eq!(card_answer("approval", &[], "A"), Some(json!({"decision":"allow_always"})));
        assert_eq!(card_answer("approval", &[], "no"), Some(json!({"decision":"deny"})));
        assert_eq!(card_answer("approval", &[], "maybe"), None, "anything else is no answer, never an allow");
        let opts = vec!["staging".to_string(), "prod".to_string()];
        assert_eq!(card_answer("question", &opts, "2"), Some(json!({"answer":"prod"})));
        assert_eq!(card_answer("question", &opts, "the dev box"), Some(json!({"answer":"the dev box"})));
    }

    #[test]
    fn events_read_as_lines() {
        let p = Paint(false);
        let mut t = Said::default();
        assert!(render(&p, &json!({"type":"delta","text":"Looking at "}), &mut t).is_empty());
        render(&p, &json!({"type":"delta","text":"the login page."}), &mut t);
        let lines = render(&p, &json!({"type":"tool_started","name":"browser","label":"Open the page","target":"https://shop.test/login"}), &mut t);
        assert_eq!(lines, vec!["Looking at the login page.".to_string(), "    ↳ Open the page https://shop.test/login".to_string()]);
        let card = render(&p, &json!({"type":"approval","id":"c1","kind":"approval","tool":"Shell","summary":"Run nmap","options":[]}), &mut t);
        assert!(card[0].contains("Approval needed — Shell: Run nmap"));
        let done = render(&p, &json!({"type":"done","reply":"Found two issues."}), &mut t);
        // A report streamed in, then the same as the final answer: shown once.
        let mut r = Said::default();
        render(&p, &json!({"type":"delta","text":"## Report\nAll   clear."}), &mut r);
        let streamed = render(&p, &json!({"type":"phase","name":"report"}), &mut r);
        assert_eq!(streamed[0], "## Report\nAll   clear.");
        let again = render(&p, &json!({"type":"done","reply":"## Report\nAll clear."}), &mut r);
        assert!(again.is_empty(), "not twice: {again:?}");
        assert_eq!(done.last().unwrap(), "Found two issues.");
        assert_eq!(clip("日本語のテキスト", 4), "日本語…");
        let c = Paint(true);
        let md = markdown(&c, "## Findings\n- **High**: `id=1` leaks\n```\nGET /a\n```\n|a|b|\n|---|---|");
        assert!(md.contains("\x1b[1;36mFindings") && md.contains("  • \x1b[1mHigh\x1b[0m: \x1b[36mid=1\x1b[0m leaks"));
        assert!(md.contains("\x1b[2m    GET /a") && !md.contains("```"));
        assert_eq!(markdown(&p, "## As written"), "## As written", "no colour: unchanged");
        assert_eq!(inline(&c, "a ** b"), "a ** b", "a lone ** stays");
        let f = json!({"title":"SQL injection","severity":"high","target":"https://shop.test/q","poc":"GET /q?id=1'","remediation":"Use bound parameters."});
        let ft = finding_text(&p, &f);
        assert!(ft.contains("## SQL injection") && ft.contains("**Severity:** high") && ft.contains("```\nGET /q?id=1'\n```") && ft.contains("### Fix"));
        let bt = brief_text(&p, &json!({"targets":["https://shop.test"],"out_of_scope":[],"instructions":""}));
        assert_eq!(bt, "Targets: https://shop.test\nOut of scope: none\nInstructions: none");
        assert_eq!(prose("<answer>Hi</answer>"), ""); assert!(!same_words("Hi", ""), "an answer nothing was said before is shown");
        assert_eq!(prose("Plan:\n<plan>{\"tasks\":[]}</plan>\nDone.\n\nRESULT: done"), "Plan:\n\nDone.");
        assert_eq!(prose("Starting <tool_call>{\"half"), "Starting");
        let g = render(&p, &json!({"type":"goal","id":"g","title":"Map","index":2,"total":2}), &mut t);
        assert_eq!(g, vec!["◆ Map".to_string()], "no 3 of 2");
    }
}

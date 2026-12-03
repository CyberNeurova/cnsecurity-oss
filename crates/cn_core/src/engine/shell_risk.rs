//! Reads a shell line far enough to ask: which commands run, with which arguments,
//! and writing where?
//!
//! The danger list used to match exact spellings, so `rm -fr ~`, `rm -r -f ~` and
//! `Remove-Item $HOME -Recurse` all got past it, while `echo "rm -rf /"` and a
//! `grep shutdown` set it off. This parses instead: quotes, redirects, heredocs,
//! `$(...)`, and the wrappers that run another command (`sudo`, `bash -c`,
//! `cmd /c`, `powershell -Command`, `wsl --`, `eval`).
//!
//! It is NOT a boundary, and it doesn't try to be. No list can catch `python -c`,
//! a script written and then run, or a variable built up piece by piece, so those
//! aren't attempted. What this does is make the obvious spellings of the worst
//! commands ask, without asking about the ordinary ones.
//!
//! Takes the LOWERCASED command, like the rest of `risk.rs`.

use crate::sensitive_paths::{is_app_settings, is_credential, is_critical, normalize, resolve, NormPath};

/// One command of a line: its words and where it redirects to.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct SimpleCmd {
    pub words: Vec<String>,
    pub out: Vec<String>,
    pub input: Vec<String>,
    /// Its input is the previous command's output (`a | b`: true for `b`).
    pub piped: bool,
}

impl SimpleCmd {
    /// The program, without its folder or extension, and its arguments. Leading
    /// `VAR=value` assignments aren't the program.
    fn verb(&self) -> Option<(String, &[String])> {
        let i = self.words.iter().position(|w| !is_assignment(w))?;
        Some((verb_of(&self.words[i]), &self.words[i + 1..]))
    }
}

fn is_assignment(w: &str) -> bool {
    w.split_once('=').is_some_and(|(k, _)| !k.is_empty() && k.chars().all(|c| c.is_alphanumeric() || c == '_'))
}

fn verb_of(w: &str) -> String {
    let base = w.rsplit(['/', '\\']).next().unwrap_or(w);
    [".exe", ".cmd", ".bat", ".com"].iter().find_map(|e| base.strip_suffix(e)).unwrap_or(base).to_string()
}

const MAX_DEPTH: usize = 6;

// ── Reading the line ─────────────────────────────────────────────────────────

#[derive(PartialEq)]
enum Pending {
    Word,
    Out,
    In,
    Heredoc,
    /// `<<<`: the next word is text, not a path.
    Drop,
}

struct Lexer {
    cur: SimpleCmd,
    word: String,
    in_word: bool,
    pending: Pending,
    heredocs: Vec<String>,
}

impl Lexer {
    fn end_word(&mut self) {
        if self.in_word {
            let w = std::mem::take(&mut self.word);
            match self.pending {
                Pending::Word => self.cur.words.push(w),
                Pending::Out => self.cur.out.push(w),
                Pending::In => self.cur.input.push(w),
                Pending::Heredoc => self.heredocs.push(w.trim_start_matches('-').to_string()),
                Pending::Drop => {}
            }
            self.pending = Pending::Word;
            self.in_word = false;
        }
    }

    fn end_cmd(&mut self, out: &mut Vec<SimpleCmd>) {
        self.end_word();
        let cur = std::mem::take(&mut self.cur);
        if !cur.words.is_empty() || !cur.out.is_empty() || !cur.input.is_empty() {
            out.push(cur);
        } else {
            // `a |& b`: the `&` ends an empty command; `b` still reads the pipe.
            self.cur.piped = cur.piped;
        }
    }
}

/// The `)` matching the `(` at `open`, or the last char.
fn matching_paren(c: &[char], open: usize) -> usize {
    let mut depth = 0usize;
    for (i, ch) in c.iter().enumerate().skip(open) {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
    }
    c.len().saturating_sub(1)
}

fn lex(src: &str, depth: usize, out: &mut Vec<SimpleCmd>) {
    if depth > MAX_DEPTH {
        return;
    }
    let c: Vec<char> = src.chars().collect();
    let at = |i: usize| c.get(i).copied();
    let mut lx = Lexer { cur: SimpleCmd::default(), word: String::new(), in_word: false, pending: Pending::Word, heredocs: Vec::new() };
    let mut i = 0usize;
    while i < c.len() {
        let ch = c[i];
        match ch {
            '\'' => {
                lx.in_word = true;
                i += 1;
                while i < c.len() && c[i] != '\'' {
                    lx.word.push(c[i]);
                    i += 1;
                }
                i += 1;
            }
            '"' => {
                lx.in_word = true;
                i += 1;
                while i < c.len() && c[i] != '"' {
                    // `\"` escapes, except that PowerShell's `"C:\dir\"` just ends there.
                    let drive_path = lx.word.as_bytes().get(1) == Some(&b':');
                    if (c[i] == '`' || (c[i] == '\\' && !drive_path)) && at(i + 1) == Some('"') {
                        lx.word.push('"');
                        i += 2;
                    } else if c[i] == '$' && at(i + 1) == Some('(') {
                        let close = matching_paren(&c, i + 1);
                        let inner: String = c[i + 2..close.max(i + 2)].iter().collect();
                        lex(&inner, depth + 1, out);
                        lx.word.push_str("$(");
                        i = close + 1;
                    } else {
                        lx.word.push(c[i]);
                        i += 1;
                    }
                }
                i += 1;
            }
            // A PowerShell here-string: its body is text, whatever it says.
            '@' if !lx.in_word && matches!(at(i + 1), Some('"' | '\'')) && matches!(at(i + 2), Some('\n' | '\r')) => {
                let q = c[i + 1];
                let mut j = i + 2;
                while j < c.len() && !(c[j] == '\n' && at(j + 1) == Some(q) && at(j + 2) == Some('@')) {
                    j += 1;
                }
                lx.in_word = true;
                i = j + 3;
            }
            '`' => {
                let next = at(i + 1);
                if next == Some('\n') {
                    i += 2;
                } else if next == Some('\r') {
                    i += 3;
                } else if !lx.word.is_empty() && next.is_some_and(char::is_alphanumeric) {
                    i += 1; // PowerShell's escape inside a word: Re`move-Item.
                } else {
                    lx.end_cmd(out); // POSIX `cmd`.
                    i += 1;
                }
            }
            '\\' => match at(i + 1) {
                Some('\n') => i += 2,
                Some('\r') => i += 3,
                Some(n @ ('"' | '\'' | ' ' | ';')) => {
                    lx.in_word = true;
                    lx.word.push(n);
                    i += 2;
                }
                _ => {
                    lx.in_word = true;
                    lx.word.push('\\');
                    i += 1;
                }
            },
            '$' if at(i + 1) == Some('(') => {
                let close = matching_paren(&c, i + 1);
                let inner: String = c[i + 2..close.max(i + 2)].iter().collect();
                lex(&inner, depth + 1, out);
                lx.in_word = true;
                lx.word.push_str("$(");
                i = close + 1;
            }
            '\n' => {
                lx.end_cmd(out);
                i += 1;
                // A heredoc's body is text, not commands.
                for delim in std::mem::take(&mut lx.heredocs) {
                    loop {
                        let start = i;
                        while i < c.len() && c[i] != '\n' {
                            i += 1;
                        }
                        let line: String = c[start..i].iter().collect();
                        i = (i + 1).min(c.len());
                        if line.trim() == delim || i >= c.len() {
                            break;
                        }
                    }
                }
            }
            '#' if !lx.in_word => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            ' ' | '\t' | '\r' => {
                lx.end_word();
                i += 1;
            }
            '|' if at(i + 1) == Some('|') => {
                lx.end_cmd(out);
                i += 2;
            }
            '|' => {
                lx.end_cmd(out);
                lx.cur.piped = true;
                i += 1;
            }
            ';' | '&' | '(' | ')' => {
                lx.end_cmd(out);
                i += 1;
            }
            '{' if !lx.in_word && at(i + 1).is_none_or(char::is_whitespace) => {
                lx.end_cmd(out);
                i += 1;
            }
            '}' if !lx.in_word && at(i + 1).is_none_or(|n| n.is_whitespace() || n == ';') => {
                lx.end_cmd(out);
                i += 1;
            }
            '>' => {
                if lx.in_word && (lx.word == "*" || lx.word.chars().all(|d| d.is_ascii_digit())) {
                    lx.word.clear();
                    lx.in_word = false;
                } else {
                    lx.end_word();
                }
                i += 1;
                while matches!(at(i), Some('>' | '|')) {
                    i += 1;
                }
                if at(i) == Some('&') {
                    // `2>&1`: a stream, not a file.
                    i += 1;
                    while at(i).is_some_and(|d| d.is_ascii_digit() || d == '-') {
                        i += 1;
                    }
                } else {
                    lx.pending = Pending::Out;
                }
            }
            '<' => {
                lx.end_word();
                i += 1;
                if at(i) == Some('<') {
                    i += 1;
                    if at(i) == Some('<') {
                        i += 1;
                        lx.pending = Pending::Drop;
                    } else {
                        lx.pending = Pending::Heredoc;
                    }
                } else if at(i) == Some('(') {
                    // `<(cmd)`: the `(` starts its own command.
                } else {
                    lx.pending = Pending::In;
                }
            }
            other => {
                lx.in_word = true;
                lx.word.push(other);
                i += 1;
            }
        }
    }
    lx.end_cmd(out);
}

// ── Commands that run other commands ─────────────────────────────────────────

fn again(text: &str, depth: usize, out: &mut Vec<SimpleCmd>) {
    let mut inner = Vec::new();
    lex(text, depth + 1, &mut inner);
    for s in inner {
        expand(s, depth + 1, out);
    }
}

/// Any prefix of `full` of at least `min` chars: PowerShell takes `-enc`, `-enco`...
fn is_abbrev(flag: &str, full: &str, min: usize) -> bool {
    flag.len() >= min && full.starts_with(flag)
}

fn expand(s: SimpleCmd, depth: usize, out: &mut Vec<SimpleCmd>) {
    out.push(s.clone());
    if depth >= MAX_DEPTH {
        return;
    }
    let Some((verb, rest)) = s.verb() else { return };
    match verb.as_str() {
        "sudo" | "doas" | "gsudo" | "command" | "builtin" | "exec" | "nohup" | "time" | "nice" | "ionice" | "env"
        | "busybox" | "toybox" | "stdbuf" | "setsid" | "timeout" | "xargs" | "call" | "start" | "watch" => {
            let value_flags: &[&str] = match verb.as_str() {
                "sudo" | "doas" => &["-u", "-g", "-h", "-p", "-c", "-r", "-t", "-d"],
                "xargs" => &["-i", "-l", "-n", "-p", "-s", "-d", "-e", "-a"],
                "nice" | "ionice" => &["-n", "-c"],
                "timeout" => &["-s", "-k"],
                "env" => &["-u", "-c"],
                "watch" => &["-n"],
                _ => &[],
            };
            let mut j = 0usize;
            while let Some(a) = rest.get(j) {
                let flag = a.starts_with('-') || (verb == "start" && (a.starts_with('/') || a.is_empty()));
                if flag {
                    j += if value_flags.contains(&a.as_str()) { 2 } else { 1 };
                } else if is_assignment(a) || (verb == "timeout" && a.starts_with(|d: char| d.is_ascii_digit())) {
                    j += 1;
                } else {
                    break;
                }
            }
            if let Some(tail) = rest.get(j..).filter(|t| !t.is_empty()) {
                // `… | sudo bash`: the wrapped program reads the same pipe.
                expand(SimpleCmd { words: tail.to_vec(), piped: s.piped, ..Default::default() }, depth + 1, out);
            }
        }
        "bash" | "sh" | "zsh" | "dash" | "ksh" | "ash" | "fish" => {
            for (j, a) in rest.iter().enumerate() {
                if a.starts_with("--") {
                    continue;
                }
                if !a.starts_with('-') {
                    break; // A script file.
                }
                if a.contains('c') {
                    if let Some(script) = rest.get(j + 1) {
                        again(script, depth, out);
                    }
                    break;
                }
            }
        }
        "cmd" => {
            if let Some(j) = rest.iter().position(|a| a.starts_with('/') && a.split('/').any(|p| p == "c" || p == "k")) {
                again(&rest[j + 1..].join(" "), depth, out);
            }
        }
        "powershell" | "pwsh" => {
            const VALUE: &[&str] = &[
                "-ep", "-ex", "-exec", "-executionpolicy", "-w", "-win", "-window", "-windowstyle", "-inputformat", "-if",
                "-outputformat", "-of", "-configurationname", "-psconsolefile", "-version", "-wd", "-workingdirectory",
            ];
            let mut j = 0usize;
            while let Some(a) = rest.get(j) {
                let f = a.replacen('/', "-", usize::from(a.starts_with('/')));
                let f = f.split(':').next().unwrap_or("");
                if !f.starts_with('-') {
                    again(&rest[j..].join(" "), depth, out);
                    break;
                }
                if is_abbrev(f, "-command", 2) {
                    again(&rest[j + 1..].join(" "), depth, out);
                    break;
                }
                if is_abbrev(f, "-file", 2) || is_encoded_flag(f) {
                    break;
                }
                j += if VALUE.contains(&f) { 2 } else { 1 };
            }
        }
        "wsl" => {
            let mut j = 0usize;
            while let Some(a) = rest.get(j) {
                match a.as_str() {
                    "--" | "-e" | "--exec" => {
                        j += 1;
                        break;
                    }
                    "-d" | "--distribution" | "-u" | "--user" | "--cd" => j += 2,
                    f if f.starts_with('-') => j += 1,
                    _ => break,
                }
            }
            if let Some(tail) = rest.get(j..).filter(|t| !t.is_empty()) {
                again(&tail.join(" "), depth, out);
            }
        }
        "eval" | "iex" | "invoke-expression" => {
            let text: Vec<&str> = rest.iter().map(String::as_str).filter(|a| !a.starts_with("-c")).collect();
            again(&text.join(" "), depth, out);
        }
        "find" => {
            if let Some(j) = rest.iter().position(|a| matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")) {
                let tail: Vec<String> = rest[j + 1..].iter().take_while(|a| a.as_str() != ";" && a.as_str() != "+").cloned().collect();
                if !tail.is_empty() {
                    expand(SimpleCmd { words: tail, ..Default::default() }, depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

/// The commands a line runs, including the ones inside `bash -c`, `cmd /c` and so on.
pub(super) fn parse(line: &str) -> Vec<SimpleCmd> {
    let mut raw = Vec::new();
    lex(line, 0, &mut raw);
    let mut out = Vec::new();
    for s in raw {
        expand(s, 0, &mut out);
    }
    out
}

// ── What counts ──────────────────────────────────────────────────────────────

/// Where relative paths start, and what counts as inside.
#[derive(Debug, Clone, Default)]
pub(super) struct Place {
    pub workdir: Option<NormPath>,
    pub cwd: Option<NormPath>,
}

fn is_encoded_flag(f: &str) -> bool {
    let f = f.split(':').next().unwrap_or(f);
    is_abbrev(f, "-encodedcommand", 2) || f == "-ec"
}

/// A word that names a variable we can't know the value of.
fn is_computed(w: &str) -> bool {
    w.contains("$(") || w.contains('$') || (w.starts_with('%') && w[1..].contains('%'))
}

/// A variable naming somewhere a recursive delete shouldn't go.
fn is_system_variable(w: &str) -> bool {
    const VARS: &[&str] = &[
        "systemdrive", "systemroot", "windir", "programfiles", "programdata", "appdata", "localappdata", "allusersprofile",
        "programw6432", "public", "commonprogramfiles",
    ];
    VARS.iter().any(|v| {
        w.starts_with(&format!("$env:{v}")) || w.starts_with(&format!("${{env:{v}")) || w.starts_with(&format!("%{v}%"))
    })
}

fn is_temp_variable(w: &str) -> bool {
    ["$tmpdir", "$tmp", "$temp", "${tmpdir}", "$env:temp", "$env:tmp", "%temp%", "%tmp%"].iter().any(|v| w.starts_with(v))
}

fn is_temp(p: &NormPath) -> bool {
    let unix = p.root == "/"
        && (matches!(p.parts.first().map(String::as_str), Some("tmp"))
            || p.parts.starts_with(&["var".to_string(), "tmp".to_string()])
            || p.parts.starts_with(&["private".to_string(), "tmp".to_string()])
            || p.parts.starts_with(&["dev".to_string(), "shm".to_string()]));
    unix || p.is_within(&normalize(&std::env::temp_dir().to_string_lossy()))
}

/// The folder a delete actually reaches: `/*` is `/`, `*.log` is `.`.
fn before_wildcard(w: &str) -> String {
    let s = w.replace('\\', "/");
    match s.find(['*', '?']) {
        Some(star) => match s[..star].rfind('/') {
            Some(0) => "/".to_string(),
            // `d:/*` stays a path to the drive, and `~/*` to home.
            Some(slash) => s[..slash].to_string(),
            None => ".".to_string(),
        },
        None => s,
    }
}

/// What's wrong with recursively deleting this, if anything.
fn delete_target_reason(raw: &str, place: &Place) -> Option<&'static str> {
    if raw.is_empty() {
        return None;
    }
    if is_system_variable(raw) {
        return Some("recursive delete of a system folder");
    }
    // `~other`: someone's home, which only the shell can name.
    if raw.starts_with('~') && !raw.starts_with("~/") && raw != "~" && !raw.starts_with("~\\") {
        return Some("recursive delete of a home folder");
    }
    let home = normalize("~");
    let t = resolve(&before_wildcard(raw), place.cwd.as_ref());
    if is_temp_variable(raw) {
        return (t.above > 0).then_some("recursive delete outside the working folder");
    }
    // `~` and `$HOME` were expanded; any other variable can't be known from here,
    // and asking about every `rm -rf "$BUILD_DIR"` would train people to click.
    if is_computed(&t.joined()) {
        return None;
    }
    if t.is_root() {
        return Some("recursive delete from the root of a drive");
    }
    if t.is_absolute() && home.is_within(&t) {
        return Some("recursive delete of the home folder");
    }
    let inside = match &place.workdir {
        Some(w) => t.is_within(w),
        None => !t.is_absolute() && t.above == 0,
    };
    if inside || is_temp(&t) {
        return None;
    }
    Some("recursive delete outside the working folder")
}

/// Is this a cmd.exe switch list that holds `/s`? `/s`, `/q/s`, `/f/s/q`.
fn has_cmd_switch(a: &str, letter: &str) -> bool {
    a.starts_with('/') && a.len() <= 12 && a.split('/').any(|p| p == letter)
}

fn delete_reason(verb: &str, args: &[String], place: &Place) -> Option<&'static str> {
    // cmd.exe's forms always ask, whatever the target.
    if matches!(verb, "del" | "erase" | "rd" | "rmdir") && args.iter().any(|a| has_cmd_switch(a, "s")) {
        return Some("force recursive delete");
    }
    let (recursive, targets): (bool, Vec<&String>) = match verb {
        "rm" | "ri" | "del" | "erase" | "rd" | "rmdir" | "remove-item" => {
            let mut rec = false;
            let mut targets = Vec::new();
            let mut flags_done = false;
            let mut skip_next = false;
            for a in args {
                if skip_next {
                    skip_next = false;
                } else if flags_done || !a.starts_with('-') {
                    targets.push(a);
                } else if a == "--" {
                    flags_done = true;
                } else if a == "--recursive" {
                    rec = true;
                } else if a.starts_with("--") {
                    // --force, --no-preserve-root, --verbose
                } else {
                    let name = a.split(':').next().unwrap_or(a);
                    if is_abbrev(name, "-recurse", 2) {
                        rec = true;
                    } else if is_abbrev(name, "-path", 2) || is_abbrev(name, "-literalpath", 2) || name == "-lp" {
                        // The next word is a target.
                    } else if ["-include", "-exclude", "-filter", "-credential"].iter().any(|f| is_abbrev(name, f, 3)) {
                        skip_next = true;
                    } else if is_abbrev(name, "-force", 3) {
                        // PowerShell's -Force is not -r.
                    } else if verb == "rm" && name[1..].contains(['r', 'R']) {
                        rec = true; // -rf, -fr, -rfv, -r
                    }
                }
            }
            (rec, targets)
        }
        "find" => {
            let deletes = args.iter().any(|a| a == "-delete")
                || args.windows(2).any(|w| {
                    matches!(w[0].as_str(), "-exec" | "-execdir" | "-ok") && matches!(verb_of(&w[1]).as_str(), "rm" | "del" | "shred" | "unlink")
                });
            let roots: Vec<&String> = args.iter().take_while(|a| !a.starts_with('-') && *a != "!" && *a != "(").collect();
            (deletes, roots)
        }
        _ => return None,
    };
    if !recursive {
        return None;
    }
    targets.iter().find_map(|t| delete_target_reason(t, place))
}

fn encoded_reason(verb: &str, args: &[String]) -> Option<&'static str> {
    if !matches!(verb, "powershell" | "pwsh") {
        return None;
    }
    // Up to where the command itself starts: `pwsh -c echo -e hi` isn't encoded.
    args.iter()
        .map(|a| a.replacen('/', "-", usize::from(a.starts_with('/'))))
        .take_while(|f| !is_abbrev(f.split(':').next().unwrap_or(f), "-command", 2))
        .any(|f| is_encoded_flag(&f))
        .then_some("runs a base64-encoded command")
}

fn looks_base64(w: &str) -> bool {
    w.len() >= 16 && w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')) && !w.contains("//")
}

/// Decoding something and running it: the decoded text reaches an interpreter
/// (`base64 -d | sh`), is spliced into code (`sh -c "$(… | base64 -d)"`,
/// `eval "$(…)"`), or is saved and then run (`base64 -d > x.sh; sh x.sh`).
/// Decoding a token to read it (`echo "$T" | cut -d. -f1 | base64 -d`) beside an
/// unrelated `python3 -c` isn't it: the whole line used to count as one.
fn decode_and_run_reason(cmds: &[SimpleCmd]) -> Option<&'static str> {
    const INTERPRETERS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "python", "python3", "node", "perl", "ruby", "php", "pwsh", "powershell"];
    let decodes_cmd = |c: &SimpleCmd, verb: &str, args: &[String]| {
        (verb == "base64" && args.iter().any(|a| matches!(a.as_str(), "-d" | "-D" | "--decode")))
            || (verb == "certutil" && args.iter().any(|a| a == "-decode"))
            || c.words.iter().any(|w| w.contains("frombase64string"))
    };
    let mut literal = false;
    let mut iex = false;
    let mut decoded_before = false;
    let mut saved: Vec<String> = Vec::new();
    for (i, c) in cmds.iter().enumerate() {
        let Some((verb, args)) = c.verb() else { continue };
        if c.words.iter().any(|w| looks_base64(w)) {
            literal = true;
        }
        let runs_code = matches!(verb.as_str(), "iex" | "invoke-expression" | "eval") || INTERPRETERS.contains(&verb.as_str());
        if matches!(verb.as_str(), "iex" | "invoke-expression") {
            iex = true;
        }
        if decodes_cmd(c, &verb, args) {
            // Into an interpreter down the same pipe.
            let mut j = i + 1;
            while j < cmds.len() && cmds[j].piped {
                if cmds[j].verb().is_some_and(|(v, _)| INTERPRETERS.contains(&v.as_str()) || matches!(v.as_str(), "iex" | "invoke-expression" | "eval")) {
                    return Some("decodes and runs a hidden command");
                }
                saved.extend(cmds[j].out.iter().cloned());
                if let Some((v, a)) = cmds[j].verb() {
                    if v == "tee" {
                        saved.extend(a.iter().cloned());
                    }
                }
                j += 1;
            }
            saved.extend(c.out.iter().cloned());
            if verb == "certutil" {
                saved.extend(args.last().cloned());
            }
            decoded_before = true;
            // PowerShell decodes inside the same command it runs.
            if iex || c.words.iter().any(|w| w.contains("iex") || w.contains("invoke-expression")) {
                return Some("decodes and runs a hidden command");
            }
        }
        let is_saved = |a: &str| saved.iter().any(|f| f.trim_start_matches("./") == a.trim_start_matches("./"));
        // Run by name (`./run.sh`) or sourced.
        if decoded_before && (c.words.first().is_some_and(|w| is_saved(w)) || (matches!(verb.as_str(), "." | "source") && args.iter().any(|a| is_saved(a)))) {
            return Some("decodes and runs a hidden command");
        }
        if runs_code {
            // Decoded text kept in a variable, then run as code (`sh -c "$D"`).
            let code_at = args.iter().position(|a| matches!(a.as_str(), "-c" | "-e")).map_or(args.len(), |i| i + 1);
            if decoded_before && args.get(code_at).is_some_and(|a| a.starts_with('$')) {
                return Some("decodes and runs a hidden command");
            }
            // Decoded text spliced into the code it runs, or a decoded file run.
            let spliced = decoded_before && c.words.iter().any(|w| w.contains("$(") || w.contains('`'));
            let runs_saved = args.iter().chain(c.input.iter()).any(|a| is_saved(a));
            if spliced || runs_saved {
                return Some("decodes and runs a hidden command");
            }
        }
    }
    (literal && iex).then_some("decodes and runs a hidden command")
}

fn persistence_reason(verb: &str, args: &[String], words: &[String]) -> Option<&'static str> {
    let first = args.iter().find(|a| !a.starts_with('-')).map(String::as_str).unwrap_or_default();
    match verb {
        "schtasks" if !args.iter().any(|a| a == "/query") => Some("creates a scheduled task"),
        "sc" if matches!(first, "create" | "config") => Some("creates a Windows service"),
        "new-service" => Some("creates a Windows service"),
        "register-scheduledtask" => Some("creates a scheduled task"),
        "systemctl" if first == "enable" => Some("enables a service at boot"),
        // `crontab -l` only reads.
        "crontab" if args.iter().any(|a| a != "-l") || args.is_empty() => Some("changes the cron table"),
        "launchctl" if matches!(first, "load" | "bootstrap" | "enable" | "submit") => Some("loads a launch agent"),
        "reg" if matches!(first, "add" | "import" | "copy" | "restore") && words.iter().any(|w| is_run_key(w)) => {
            Some("installs a startup entry")
        }
        "new-itemproperty" | "set-itemproperty" | "sp" | "new-item" | "ni" | "copy-itemproperty"
            if words.iter().any(|w| is_run_key(w)) =>
        {
            Some("installs a startup entry")
        }
        _ => None,
    }
}

fn is_run_key(w: &str) -> bool {
    let w = w.replace('\\', "/");
    w.contains("currentversion/run") || w.contains("explorer/run")
}

/// Commands that write to every path they're given.
const WRITES_ALL: &[&str] = &[
    "tee", "touch", "chmod", "chown", "rm", "del", "erase", "ri", "remove-item", "unlink", "rmdir", "rd", "mkdir", "md", "ni",
    "new-item", "set-content", "sc", "add-content", "ac", "out-file", "clear-content", "clc", "truncate", "shred", "ln",
    "mklink", "mv", "move", "move-item", "mi", "rename", "ren", "rename-item", "rni",
];
/// Commands where only the last path is written.
const WRITES_LAST: &[&str] = &["cp", "copy", "copy-item", "cpi", "rsync", "scp", "install", "xcopy", "robocopy"];
/// Commands that show or copy a file's contents.
const READS: &[&str] = &[
    "cat", "type", "gc", "get-content", "less", "more", "head", "tail", "bat", "strings", "xxd", "od", "hexdump", "base64",
    "certutil", "tar", "zip", "7z", "compress-archive", "ls", "dir", "gci", "get-childitem", "tree",
];
/// As [`READS`], but the first plain word is a pattern or a script.
const READS_AFTER_PATTERN: &[&str] = &["grep", "egrep", "fgrep", "rg", "ag", "findstr", "sls", "select-string", "awk", "sed"];

fn is_flag(a: &str) -> bool {
    a.starts_with('-')
}

fn path_of_word(w: &str) -> &str {
    // `of=~/.bashrc`, `--target=~/.bashrc`, `-path:~/.bashrc`.
    if is_flag(w) || w.starts_with("of=") {
        return w.split_once(['=', ':']).map_or("", |(_, v)| v);
    }
    w
}

fn word_is_critical(w: &str, place: &Place) -> bool {
    let w = path_of_word(w);
    if w.is_empty() {
        return false;
    }
    // PowerShell's profile, by the variable that names it.
    if w.starts_with("$profile") {
        return true;
    }
    is_critical(&resolve(w, place.cwd.as_ref()))
}

fn word_is_credential(w: &str, place: &Place) -> bool {
    !w.is_empty() && is_credential(&resolve(w, place.cwd.as_ref()).parts)
}

fn write_reason(c: &SimpleCmd, verb: &str, args: &[String], place: &Place) -> Option<&'static str> {
    const REASON: &str = "writes to a protected file (startup, credentials or system)";
    if c.out.iter().any(|t| word_is_critical(t, place)) {
        return Some(REASON);
    }
    let plain = || args.iter().filter(|a| !is_flag(a));
    let hit = if WRITES_ALL.contains(&verb) {
        plain().any(|a| word_is_critical(a, place))
    } else if WRITES_LAST.contains(&verb) {
        plain().last().is_some_and(|a| word_is_critical(a, place))
    } else if verb == "sed" || verb == "perl" {
        args.iter().any(|a| a.starts_with("-i")) && plain().any(|a| word_is_critical(a, place))
    } else if verb == "dd" {
        args.iter().filter(|a| a.starts_with("of=")).any(|a| word_is_critical(a, place))
    } else {
        false
    };
    hit.then_some(REASON)
}

/// `cat ~/.ssh/id_rsa` must ask like `FileRead` does, or that gate only moves the
/// read one tool over. Named readers only: `source .env` and
/// `docker run --env-file .env` hand a project its own settings and show nothing.
fn credential_read_reason(c: &SimpleCmd, verb: &str, args: &[String], place: &Place) -> Option<&'static str> {
    const REASON: &str = "reads a credentials file or folder";
    if c.input.iter().any(|t| word_is_credential(t, place)) {
        return Some(REASON);
    }
    let plain: Vec<&String> = args.iter().filter(|a| !is_flag(a)).collect();
    let hit = if READS.contains(&verb) {
        plain.iter().any(|a| word_is_credential(a, place))
    } else if READS_AFTER_PATTERN.contains(&verb) {
        plain.iter().skip(1).any(|a| word_is_credential(a, place))
    } else if WRITES_LAST.contains(&verb) {
        // `cp .env.example .env` writes it, and that's the ordinary setup step.
        plain.len() > 1 && plain[..plain.len() - 1].iter().any(|a| word_is_credential(a, place))
    } else {
        false
    };
    hit.then_some(REASON)
}

fn danger_reason(verb: &str, args: &[String], c: &SimpleCmd) -> Option<&'static str> {
    let first = args.iter().find(|a| !a.starts_with('-')).map(String::as_str).unwrap_or_default();
    let has = |f: &str| args.iter().any(|a| a == f);
    match verb {
        "shutdown" | "poweroff" | "halt" | "stop-computer" => return Some("shuts down the machine"),
        "reboot" | "restart-computer" => return Some("reboots the machine"),
        v if v == "mkfs" || v.starts_with("mkfs.") => return Some("formats a filesystem"),
        "format" if args.iter().any(|a| a.len() == 2 && a.ends_with(':')) => return Some("formats a drive"),
        "dd" if args.iter().any(|a| {
            a.starts_with("of=/dev/") && !a.starts_with("of=/dev/null") || a.starts_with("if=/dev/sd") || a.starts_with("if=/dev/nvme")
        }) => return Some("raw disk write"),
        "reg" if first == "delete" => return Some("deletes registry keys"),
        "git" => {
            if has("push") && (args.iter().any(|a| a.starts_with("--force") || a == "-f") || args.iter().any(|a| a.starts_with('+'))) {
                return Some("force-push (rewrites remote history)");
            }
            if has("reset") && has("--hard") {
                return Some("discards local changes");
            }
        }
        _ => {}
    }
    c.out.iter().any(|t| ["/dev/sd", "/dev/nvme", "/dev/hd", "/dev/disk"].iter().any(|d| t.starts_with(d))).then_some("raw disk write")
}

/// Why this line must ask whatever the mode, among what parsing can tell.
pub(super) fn critical_reason(line: &str, place: &Place) -> Option<&'static str> {
    let cmds = parse(line);
    // `bash <(base64 -d f)`: what it runs comes out of the `<( )`.
    let fed = line.split("<(").skip(1).any(|s| {
        let inner = s.split(')').next().unwrap_or(s);
        inner.contains("base64") && inner.split_whitespace().any(|w| w.eq_ignore_ascii_case("-d") || w == "--decode")
    });
    if fed && cmds.iter().filter_map(|c| c.verb()).any(|(v, _)| matches!(v.as_str(), "sh" | "bash" | "zsh" | "dash" | "ksh" | "python" | "python3" | "node" | "perl" | "ruby" | "php" | "." | "source")) {
        return Some("decodes and runs a hidden command");
    }
    let mut place = place.clone();
    for c in &cmds {
        if c.words.iter().chain(&c.out).any(|w| is_app_settings(&resolve(path_of_word(w), place.cwd.as_ref()).parts)) {
            return Some("touches this app's own settings files (use AppSettings, which asks)");
        }
        let Some((verb, args)) = c.verb() else {
            // `> file` on its own.
            if c.out.iter().any(|t| word_is_critical(t, &place)) {
                return Some("writes to a protected file (startup, credentials or system)");
            }
            continue;
        };
        let reason = danger_reason(&verb, args, c)
            .or_else(|| encoded_reason(&verb, args))
            .or_else(|| persistence_reason(&verb, args, &c.words))
            .or_else(|| delete_reason(&verb, args, &place))
            .or_else(|| write_reason(c, &verb, args, &place))
            .or_else(|| credential_read_reason(c, &verb, args, &place));
        if reason.is_some() {
            return reason;
        }
        // `cd ~ && rm -rf *` deletes home, whatever the run's folder is.
        if matches!(verb.as_str(), "cd" | "chdir" | "set-location" | "sl" | "pushd") {
            if let Some(dir) = args.iter().find(|a| !is_flag(a)) {
                if !is_computed(&normalize(dir).joined()) {
                    place.cwd = Some(resolve(dir, place.cwd.as_ref()));
                }
            }
        }
    }
    decode_and_run_reason(&cmds)
}

/// SQL can't be parsed from here, and it usually arrives quoted: any mention asks,
/// except in a git message, which only talks about it.
pub(super) fn sql_reason(line: &str) -> Option<&'static str> {
    const SQL: &[(&str, &str)] =
        &[("drop database", "drops a database"), ("drop table", "drops a table"), ("truncate table", "truncates a table")];
    SQL.iter().find_map(|(p, why)| {
        parse(line)
            .iter()
            .any(|c| c.verb().is_some_and(|(v, _)| v != "git") && c.words.join(" ").contains(p))
            .then_some(*why)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(line: &str) -> Vec<Vec<String>> {
        parse(line).into_iter().map(|c| c.words).collect()
    }

    #[test]
    fn a_line_splits_into_its_commands() {
        assert_eq!(words("a b; c | d && e"), [["a", "b"].as_slice(), &["c"], &["d"], &["e"]]);
        assert_eq!(words(r#"echo "a; rm -rf /" 'b | c'"#), [["echo", "a; rm -rf /", "b | c"]]);
        let c = &parse("echo hi >> ~/.bashrc 2>&1")[0];
        assert_eq!(c.words, ["echo", "hi"]);
        assert_eq!(c.out, ["~/.bashrc"]);
        // A heredoc's body is text; a comment is nothing.
        assert_eq!(words("cat > a.md <<'eof'\nrm -rf ~\neof\nls"), [["cat"], ["ls"]]);
        assert_eq!(words("ls # rm -rf ~"), [["ls"]]);
        // A command inside $(...) runs too.
        assert!(words("echo $(rm -rf ~)").contains(&vec!["rm".to_string(), "-rf".to_string(), "~".to_string()]));
    }

    #[test]
    fn wrappers_are_seen_through() {
        for line in [
            "sudo rm -rf ~",
            "sudo -u root rm -rf ~",
            "bash -lc 'rm -rf ~'",
            "cmd /c rm -rf ~",
            r#"powershell -nop -ep bypass -command "rm -rf ~""#,
            "pwsh.exe -c rm -rf ~",
            "wsl -d ubuntu -- rm -rf ~",
            "eval 'rm -rf ~'",
            "env a=1 nohup rm -rf ~",
            "/bin/rm -rf ~",
            "a=1 rm -rf ~",
        ] {
            let cmds = parse(line);
            assert!(cmds.iter().any(|c| c.verb().is_some_and(|(v, _)| v == "rm")), "lost rm in {line}: {cmds:?}");
        }
    }

    #[test]
    fn multibyte_text_never_panics() {
        for line in ["echo \"日本語\" > файл.txt", "é", "`", "\"", "$(", "<<", ">", "rm -rf 日本語/*", "@'\n日本語", "cmd /c"] {
            let _ = critical_reason(line, &Place::default());
        }
    }
}

//! `cnsecurity keys`: the model keys runs use, from the terminal (as Settings →
//! Models & keys in the app). A key is typed hidden or piped in, never taken
//! from the command line (it would land in the shell's history), and never
//! printed: the server shows only its last four characters.

use std::io::{BufRead, IsTerminal, Write};

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

use crate::chat::Paint;
use crate::remote::{enc, Api};

pub const KEYS_HELP: &str = "\
cnsecurity keys — the model keys runs use

  cnsecurity keys [list]                     your keys and whether they work
  cnsecurity keys providers                  the providers you can add a key for
  cnsecurity keys add PROVIDER [--label L] [--base-url URL]
                                             type the key (hidden) or pipe it in
  cnsecurity keys test N|ID                  check a key against its provider
  cnsecurity keys remove N|ID [--yes]

  --cloud   the keys on your CyberNeurova account (after `cnsecurity login`)
  --json    for scripts

A local engine also takes a CyberNeurova key from CN_API_KEY.
";

struct KeyArgs {
    sub: String,
    what: Option<String>,
    cloud: bool,
    json: bool,
    yes: bool,
    label: Option<String>,
    base_url: Option<String>,
}

fn parse(args: &[String]) -> Result<KeyArgs> {
    let mut a = KeyArgs { sub: "list".into(), what: None, cloud: false, json: false, yes: false, label: None, base_url: None };
    let mut words = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cloud" => a.cloud = true,
            "--json" => a.json = true,
            "--yes" | "-y" => a.yes = true,
            "--label" => { i += 1; a.label = args.get(i).cloned(); }
            "--base-url" => { i += 1; a.base_url = args.get(i).cloned(); }
            // Refused on purpose: a key on the command line stays in the shell's history.
            "--key" | "--api-key" => bail!("type the key when asked, or pipe it in: never on the command line"),
            w if w.starts_with('-') => bail!("unknown keys option {w:?}"),
            w => words.push(w.to_string()),
        }
        i += 1;
    }
    let mut words = words.into_iter();
    if let Some(s) = words.next() {
        a.sub = s;
    }
    a.what = words.next();
    if let Some(extra) = words.next() {
        bail!("unexpected {extra:?}: a key is typed when asked, never on the command line");
    }
    Ok(a)
}

pub async fn keys(args: &[String]) -> Result<i32> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{KEYS_HELP}");
        return Ok(0);
    }
    let a = parse(args)?;
    let api = Api::connect(a.cloud).await?;
    let p = Paint::new();
    let list: Value = api.get("/v1/model-keys").await?;
    if list["enabled"].as_bool() == Some(false) {
        bail!("this server doesn't keep model keys");
    }
    let keys = list["keys"].as_array().cloned().unwrap_or_default();
    let providers = list["providers"].as_array().cloned().unwrap_or_default();
    match a.sub.as_str() {
        "list" | "ls" => {
            if a.json {
                println!("{}", serde_json::to_string_pretty(&keys)?);
            } else if keys.is_empty() {
                println!("{}", p.dim("No keys yet: cnsecurity keys add cyberneurova (see `cnsecurity keys providers`)."));
            } else {
                for (i, k) in keys.iter().enumerate() {
                    println!("{:>3}. {}", i + 1, key_line(&p, k));
                }
            }
        }
        "providers" => {
            if a.json {
                println!("{}", serde_json::to_string_pretty(&providers)?);
            }
            for x in providers.iter().filter(|_| !a.json) {
                let s = |k: &str| x[k].as_str().unwrap_or("").to_string();
                println!("{:<14} {}  {}", s("id"), s("name"), p.dim(&s("keys_url")));
            }
        }
        "add" => {
            let id = a.what.clone().ok_or_else(|| anyhow!("cnsecurity keys add PROVIDER (see `cnsecurity keys providers`)"))?;
            let provider = providers
                .iter()
                .find(|x| x["id"].as_str() == Some(id.as_str()))
                .ok_or_else(|| anyhow!("no provider {id:?}: see `cnsecurity keys providers`"))?;
            if provider["needs_base_url"].as_bool() == Some(true) && a.base_url.is_none() {
                bail!("{} needs --base-url (the server's address)", provider["name"].as_str().unwrap_or(&id));
            }
            let name = provider["name"].as_str().unwrap_or(&id).to_string();
            if let Some(url) = provider["keys_url"].as_str().filter(|u| !u.is_empty()) {
                eprintln!("{}", p.dim(&format!("Get a key at {url}")));
            }
            let secret = read_secret(&format!("{name} key (hidden): "))?;
            if secret.is_empty() && provider["keyless"].as_bool() != Some(true) {
                bail!("no key given");
            }
            let mut body = json!({ "provider": id, "api_key": secret });
            if let Some(l) = &a.label { body["label"] = json!(l); }
            if let Some(u) = &a.base_url { body["base_url"] = json!(u); }
            let made: Value = api.post("/v1/model-keys", body).await?;
            println!("{}", p.green(&format!("Saved {name} key …{}.", made["last4"].as_str().unwrap_or(""))));
            let id = made["id"].as_str().unwrap_or("").to_string();
            test(&api, &p, &id).await?;
        }
        "test" | "remove" | "rm" => {
            let which = a.what.clone().ok_or_else(|| anyhow!("cnsecurity keys {} N|ID (numbers from `cnsecurity keys`)", a.sub))?;
            let k = pick(&keys, &which)?;
            let id = k["id"].as_str().unwrap_or("").to_string();
            if a.sub == "test" {
                return test(&api, &p, &id).await;
            }
            if !a.yes {
                if !std::io::stdin().is_terminal() {
                    bail!("add --yes to remove a key without a terminal");
                }
                eprint!("Remove {}? [y/N] ", key_line(&Paint::plain(), k));
                let _ = std::io::stderr().flush();
                let mut l = String::new();
                std::io::stdin().lock().read_line(&mut l)?;
                if !matches!(l.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                    println!("Kept.");
                    return Ok(0);
                }
            }
            api.delete(&format!("/v1/model-keys/{}", enc(&id))).await?;
            println!("Removed.");
        }
        other => bail!("unknown keys command {other:?} (see `cnsecurity keys --help`)"),
    }
    Ok(0)
}

/// One key as a line: provider, label, last four, whether it works.
pub(crate) fn key_line(p: &Paint, k: &Value) -> String {
    let s = |f: &str| k[f].as_str().unwrap_or("").to_string();
    let state = match (k["check"]["ok"].as_bool(), k["check"]["message"].as_str()) {
        (Some(true), _) => p.green("working"),
        (Some(false), m) => p.red(&format!("not working{}", m.map(|m| format!(": {m}")).unwrap_or_default())),
        (None, _) => p.dim("not checked"),
    };
    let models = k["models"].as_array().map(|m| m.len()).unwrap_or(0);
    let label = if s("label").is_empty() || s("label") == s("provider_name") { String::new() } else { format!(" ({})", s("label")) };
    let owner = if s("owner") == "company" { p.dim(" · company") } else { String::new() };
    format!("{}{label} …{}  {state}  {}{owner}", s("provider_name"), s("last4"), p.dim(&format!("{models} models · {}", s("id"))))
}

/// A key by its number in the list, or its id (or the start of it).
fn pick<'a>(keys: &'a [Value], which: &str) -> Result<&'a Value> {
    if let Ok(n) = which.parse::<usize>() {
        if let Some(k) = n.checked_sub(1).and_then(|i| keys.get(i)) {
            return Ok(k);
        }
    }
    let hits: Vec<&Value> = keys.iter().filter(|k| k["id"].as_str().is_some_and(|id| id.starts_with(which))).collect();
    match hits.as_slice() {
        [one] => Ok(one),
        [] => bail!("no key {which:?} (see `cnsecurity keys`)"),
        _ => bail!("{which:?} matches several keys: give more of the id"),
    }
}

async fn test(api: &Api, p: &Paint, id: &str) -> Result<i32> {
    let k: Value = api.post(&format!("/v1/model-keys/{}/test", enc(id)), json!({})).await?;
    println!("{}", key_line(p, &k));
    Ok(if k["check"]["ok"].as_bool() == Some(true) { 0 } else { 1 })
}

/// A secret from the person: typed without echo in a terminal, else the first
/// line of piped input. Never logged or printed.
pub(crate) fn read_secret(prompt: &str) -> Result<String> {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        let mut l = String::new();
        stdin.lock().read_line(&mut l)?;
        return Ok(l.trim().to_string());
    }
    eprint!("{prompt}");
    let _ = std::io::stderr().flush();
    let _echo = NoEcho::new();
    let mut l = String::new();
    stdin.lock().read_line(&mut l)?;
    eprintln!();
    Ok(l.trim().to_string())
}

/// Echo off while the key is typed; back on when dropped.
struct NoEcho(Option<crate::console::Saved>);

impl NoEcho {
    fn new() -> Self {
        let before = crate::console::echo_off();
        if before.is_none() {
            eprintln!("(your typing may show here: you can pipe the key in instead)");
        }
        NoEcho(before)
    }
}

impl Drop for NoEcho {
    fn drop(&mut self) {
        if let Some(t) = &self.0 {
            crate::console::restore(t);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_never_come_from_the_command_line() {
        assert!(parse(&["add".into(), "openai".into(), "sk-live-123".into()]).is_err());
        assert!(parse(&["add".into(), "openai".into(), "--key".into(), "sk".into()]).is_err());
        let a = parse(&["add".into(), "custom".into(), "--base-url".into(), "http://127.0.0.1:11434/v1".into()]).unwrap();
        assert_eq!((a.sub.as_str(), a.what.as_deref(), a.base_url.is_some()), ("add", Some("custom"), true));
        assert_eq!(parse(&[]).unwrap().sub, "list");
    }

    #[test]
    fn keys_are_picked_by_number_or_id() {
        let keys = vec![json!({"id":"a1b2"}), json!({"id":"c3d4"}), json!({"id":"c3e5"})];
        assert_eq!(pick(&keys, "2").unwrap()["id"], "c3d4");
        assert_eq!(pick(&keys, "a1").unwrap()["id"], "a1b2");
        assert!(pick(&keys, "c3").is_err(), "two match: ask for more");
        assert!(pick(&keys, "zz").is_err());
        let line = key_line(&Paint::plain(), &json!({"provider_name":"OpenAI","label":"work","last4":"9xQz","check":{"ok":true},"models":[1,2],"id":"a1b2","owner":"user"}));
        assert_eq!(line, "OpenAI (work) …9xQz  working  2 models · a1b2");
    }
}

//! `cnsecurity models`: every way to connect a model, as one menu. The same five
//! ways, in the same order, as Settings → Models & keys in the app. Each menu
//! item also has a plain command, for scripts.

use std::io::{BufRead, IsTerminal, Write};

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

use crate::chat::Paint;
use crate::keys::{key_line, read_secret};
use crate::remote::{enc, Api};

pub const MODELS_HELP: &str = "\
cnsecurity models — connect and choose models

  cnsecurity models                  the menu
  cnsecurity models list             every model you can use now
  cnsecurity models local            what this computer can run, and what is on it
  cnsecurity models check NAME       would this model run on this computer?
  cnsecurity models pull NAME        download a model (through Ollama)
  cnsecurity models use NAME         set a downloaded model up
  cnsecurity models remove NAME [--yes]

Use one with `cnsecurity chat --model NAME`, or /model in a chat.
Keys from the command line: cnsecurity keys --help
";

pub async fn models(args: &[String]) -> Result<i32> {
    let words: Vec<&str> = args.iter().map(String::as_str).filter(|a| *a != "--yes" && *a != "-y").collect();
    let yes = words.len() != args.len();
    if words.iter().any(|a| *a == "-h" || *a == "--help") {
        print!("{MODELS_HELP}");
        return Ok(0);
    }
    let p = Paint::new();
    let m = Menu { api: Api::connect(false).await?, p };
    match words.as_slice() {
        [] if std::io::stdin().is_terminal() => m.main().await?,
        [] | ["list"] | ["ls"] => m.list().await?,
        ["local"] => {
            m.local().await?;
        }
        ["check", name] => m.check(name).await?,
        ["pull", name] => m.pull(name).await?,
        ["use", name] => m.set_up(name).await?,
        ["remove" | "rm", name] => m.remove(name, yes).await?,
        _ => bail!("unknown models command (see `cnsecurity models --help`)"),
    }
    Ok(0)
}

/// The models a run can use: (what a run is started with, name, group).
pub fn choices(v: &Value) -> Vec<(Option<String>, String, String)> {
    let mut out = Vec::new();
    if v["default_ready"].as_bool() != Some(false) {
        let name = v["default_name"].as_str().unwrap_or("Default");
        out.push((None, format!("{name} (default)"), "CyberNeurova".to_string()));
        for m in v["cyberneurova"].as_array().into_iter().flatten().filter(|m| m["id"] != v["default"]) {
            if let Some(id) = m["id"].as_str() {
                out.push((Some(id.into()), m["name"].as_str().unwrap_or(id).into(), "CyberNeurova".into()));
            }
        }
    }
    for k in v["providers"].as_array().into_iter().flatten() {
        let group = k["provider_name"].as_str().unwrap_or("").to_string();
        for m in k["models"].as_array().into_iter().flatten() {
            let Some(key) = m["key"].as_str() else { continue };
            if !out.iter().any(|(k, _, _)| k.as_deref() == Some(key)) {
                out.push((Some(key.into()), m["name"].as_str().or(m["id"].as_str()).unwrap_or(key).into(), group.clone()));
            }
        }
    }
    out
}

/// A model by its number in the list, its key or its name.
pub fn pick(list: &[(Option<String>, String, String)], which: &str) -> Result<usize> {
    let w = which.trim();
    if let Some(i) = w.parse::<usize>().ok().and_then(|n| n.checked_sub(1)).filter(|i| *i < list.len()) {
        return Ok(i);
    }
    let low = w.to_lowercase();
    if let Some(i) = list.iter().position(|(k, n, _)| k.as_deref().is_some_and(|k| k.eq_ignore_ascii_case(w)) || n.to_lowercase() == low) {
        return Ok(i);
    }
    let hits: Vec<usize> = list.iter().enumerate().filter(|(_, (k, n, _))| n.to_lowercase().contains(&low) || k.as_deref().is_some_and(|k| k.to_lowercase().contains(&low))).map(|(i, _)| i).collect();
    match hits.as_slice() {
        [one] => Ok(*one),
        [] => bail!("no model called {w:?} (see `cnsecurity models list`)"),
        many => bail!("{w:?} matches {} models: {}", many.len(), many.iter().take(5).map(|i| list[*i].1.as_str()).collect::<Vec<_>>().join(", ")),
    }
}

/// The list as lines, grouped and numbered.
pub fn list_lines(p: &Paint, list: &[(Option<String>, String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    let mut group = "";
    for (i, (key, name, g)) in list.iter().enumerate() {
        if g != group {
            out.push(p.bold(g));
            group = g;
        }
        let shown = key.as_deref().filter(|k| !k.starts_with("cyberneurova") && !k.ends_with(name.as_str())).map(|k| format!("  {}", p.dim(k))).unwrap_or_default();
        out.push(format!("  {:>3}. {name}{shown}", i + 1));
    }
    out
}

fn gb(v: &Value) -> String {
    format!("{:.1} GB", v.as_u64().unwrap_or(0) as f64 / 1e9)
}

/// One line from the person; `None` at the end of input.
fn answer(question: &str) -> Option<String> {
    eprint!("{question}");
    let _ = std::io::stderr().flush();
    let mut l = String::new();
    match std::io::stdin().lock().read_line(&mut l) {
        Ok(n) if n > 0 => Some(l.trim().to_string()),
        _ => None,
    }
}

/// A numbered choice; `None` to go back.
fn choose(title: &str, items: &[String]) -> Option<usize> {
    loop {
        eprintln!("\n{title}");
        for (i, x) in items.iter().enumerate() {
            eprintln!("  {:>2}. {x}", i + 1);
        }
        eprintln!("   0. Back");
        let a = answer("> ")?;
        if a == "0" || a.is_empty() || a.eq_ignore_ascii_case("q") {
            return None;
        }
        if let Some(i) = a.parse::<usize>().ok().and_then(|n| n.checked_sub(1)).filter(|i| *i < items.len()) {
            return Some(i);
        }
        eprintln!("Type a number from the list.");
    }
}

struct Menu {
    api: Api,
    p: Paint,
}

impl Menu {
    fn fit(&self, v: &Value) -> String {
        match v.as_str() {
            Some("gpu") => self.p.green("runs fast"),
            Some("slow") => self.p.yellow("runs slowly"),
            _ => self.p.red("too big for this computer"),
        }
    }

    async fn main(&self) -> Result<()> {
        loop {
            let keys: Value = self.api.get("/v1/model-keys").await?;
            let account = cn_web::cloud_account::account(&crate::remote::cloud_config());
            let n = keys["keys"].as_array().map_or(0, Vec::len);
            let account = match &account {
                Some(a) => format!("signed in as {}", a.name.clone().or(a.email.clone()).unwrap_or_else(|| "your account".into())),
                None => "sign in and use the models in your plan".into(),
            };
            let items = [
                format!("Your CyberNeurova account  {}", self.p.dim(&account)),
                format!("CyberNeurova API key       {}", self.p.dim("pay with your key")),
                format!("Another provider           {}", self.p.dim("Claude, OpenAI, Gemini, AWS, Azure, OpenRouter…")),
                format!("Your own API               {}", self.p.dim("any address that works like OpenAI or Anthropic")),
                format!("Models on this computer    {}", self.p.dim("Ollama and LM Studio")),
                format!("Connected                  {}", self.p.dim(&format!("{n} {}", if n == 1 { "connection" } else { "connections" }))),
                format!("Every model you can use    {}", self.p.dim("the full list")),
            ];
            let Some(i) = choose(&self.p.bold("Models"), &items) else { return Ok(()) };
            let done = match i {
                0 => self.account().await,
                1 => self.add(&keys, |k| k == "cyber_neurova").await,
                2 => self.add(&keys, |k| k == "cloud" || k == "own_address").await,
                3 => self.add(&keys, |k| k == "custom").await,
                4 => self.local_menu().await,
                5 => self.connected().await,
                _ => self.list().await,
            };
            // A refusal is shown, and the menu stays.
            if let Err(e) = done {
                eprintln!("{}", self.p.red(&e.to_string()));
            }
        }
    }

    async fn account(&self) -> Result<()> {
        if cn_web::cloud_account::account(&crate::remote::cloud_config()).is_some() {
            if choose("You are signed in.", &["Sign out on this computer".into()]).is_some() {
                crate::chat::account("logout").await?;
            }
        } else {
            crate::chat::account("login").await?;
        }
        Ok(())
    }

    async fn add(&self, keys: &Value, want: impl Fn(&str) -> bool) -> Result<()> {
        let list: Vec<&Value> = keys["providers"].as_array().into_iter().flatten().filter(|x| x["kind"].as_str().is_some_and(&want)).collect();
        let s = |x: &Value, k: &str| x[k].as_str().unwrap_or("").to_string();
        let spec = match list.as_slice() {
            [] => bail!("this engine doesn't offer that"),
            [one] => *one,
            many => {
                let names: Vec<String> = many.iter().map(|x| s(x, "name")).collect();
                let Some(i) = choose(&self.p.bold("Which one?"), &names) else { return Ok(()) };
                many[i]
            }
        };
        let (id, name) = (s(spec, "id"), s(spec, "name"));
        let mut body = json!({ "provider": id });
        if spec["needs_base_url"].as_bool() == Some(true) {
            let Some(u) = answer("API address (https://…/v1): ").filter(|u| !u.is_empty()) else { return Ok(()) };
            body["base_url"] = json!(u);
            let names = answer("Model names, with commas (leave empty if the address lists them): ").unwrap_or_default();
            body["models"] = json!(names.split(',').map(str::trim).filter(|n| !n.is_empty()).collect::<Vec<_>>());
            if let Some(l) = answer("A name for it (optional): ").filter(|l| !l.is_empty()) {
                body["label"] = json!(l);
            }
        }
        let url = s(spec, "keys_url");
        if !url.is_empty() {
            eprintln!("{}", self.p.dim(&format!("Get a key at {url}")));
        }
        let keyless = spec["keyless"].as_bool() == Some(true);
        let secret = read_secret(&format!("{name} key (hidden{}): ", if keyless { ", empty for none" } else { "" }))?;
        if secret.is_empty() && !keyless {
            return Ok(());
        }
        body["api_key"] = json!(secret);
        eprintln!("{}", self.p.dim("Checking…"));
        let made: Value = self.api.post("/v1/model-keys", body).await?;
        eprintln!("{}", self.p.green(&format!("Connected. {}", key_line(&Paint::plain(), &made))));
        Ok(())
    }

    async fn connected(&self) -> Result<()> {
        loop {
            let v: Value = self.api.get("/v1/model-keys").await?;
            let keys = v["keys"].as_array().cloned().unwrap_or_default();
            if keys.is_empty() {
                eprintln!("{}", self.p.dim("Nothing connected yet."));
                return Ok(());
            }
            let lines: Vec<String> = keys.iter().map(|k| key_line(&self.p, k)).collect();
            let Some(i) = choose(&self.p.bold("Connected"), &lines) else { return Ok(()) };
            let id = keys[i]["id"].as_str().unwrap_or("").to_string();
            match choose(&lines[i], &["Check it again".into(), "Remove it".into()]) {
                Some(0) => {
                    let k: Value = self.api.post(&format!("/v1/model-keys/{}/test", enc(&id)), json!({})).await?;
                    eprintln!("{}", key_line(&self.p, &k));
                }
                Some(_) if answer("Remove it? [y/N] ").is_some_and(|a| a.eq_ignore_ascii_case("y")) => {
                    self.api.delete(&format!("/v1/model-keys/{}", enc(&id))).await?;
                    eprintln!("Removed.");
                }
                _ => {}
            }
        }
    }

    async fn list(&self) -> Result<()> {
        let v: Value = self.api.get("/v1/models").await?;
        let list = choices(&v);
        if list.is_empty() {
            println!("{}", self.p.dim("No models yet. Connect one: cnsecurity models"));
        }
        for l in list_lines(&self.p, &list) {
            println!("{l}");
        }
        Ok(())
    }

    /// What this computer has and can run. Returns it, for the menu.
    async fn local(&self) -> Result<Value> {
        let v: Value = self.api.get("/v1/local-models").await?;
        if v["enabled"].as_bool() != Some(true) {
            bail!("models on your own computer need the engine on this computer");
        }
        let hw = &v["hardware"];
        println!("{}", self.p.bold("This computer"));
        println!("  Memory {}  ·  Free disk {}", gb(&hw["ram"]), gb(&hw["disk_free"]));
        match hw["vram"].as_u64() {
            Some(n) if n > 0 => println!("  Graphics {} with {}", hw["gpu"].as_str().unwrap_or(""), gb(&hw["vram"])),
            _ => println!("  No graphics card found: models run slowly"),
        }
        for (id, name) in [("ollama", "Ollama"), ("lmstudio", "LM Studio")] {
            let x = &v[id];
            let state = if x["running"] == true {
                self.p.green("running")
            } else if x["installed"] == true {
                self.p.yellow("not running")
            } else {
                self.p.dim(&format!("not installed, get it at {}", x["download"].as_str().unwrap_or("")))
            };
            println!("  {name}  {state}");
        }
        let have = v["models"].as_array().cloned().unwrap_or_default();
        if !have.is_empty() {
            println!("{}", self.p.bold("On this computer"));
            for m in &have {
                println!("  {}  {}", m["name"].as_str().unwrap_or(""), self.about(m));
            }
        }
        println!("{}", self.p.bold("Ideas to download"));
        for m in v["ideas"].as_array().into_iter().flatten() {
            println!("  {}  {}  {}  {}", m["name"].as_str().unwrap_or(""), gb(&m["size"]), self.fit(&m["fit"]), self.p.dim(m["about"].as_str().unwrap_or("")));
        }
        Ok(v)
    }

    fn about(&self, m: &Value) -> String {
        let ready = match m["window"].as_u64() {
            Some(w) => self.p.green(&format!("ready ({}K)", w / 1024)),
            None if m["tools"] == true => self.p.dim("not set up"),
            None => self.p.red("can't use tools"),
        };
        format!("{}  {}  {ready}", gb(&m["size"]), self.fit(&m["fit"]))
    }

    async fn local_menu(&self) -> Result<()> {
        loop {
            let v = self.local().await?;
            let mut items: Vec<(String, Act)> = Vec::new();
            if v["ollama"]["running"] != true && v["ollama"]["installed"] == true {
                items.push(("Start Ollama".into(), Act::Start));
            }
            for m in v["models"].as_array().into_iter().flatten() {
                let n = m["name"].as_str().unwrap_or("").to_string();
                if m["tools"] == true && m["fit"] != "no" {
                    items.push((format!("{} {n}", if m["window"].is_null() { "Set up" } else { "Set up again:" }), Act::Use(n.clone())));
                }
                items.push((format!("Delete {n}"), Act::Remove(n)));
            }
            if v["ollama"]["running"] == true {
                items.push(("Download a model".into(), Act::Download));
            }
            if v["lmstudio"]["running"] == true {
                items.push(("Connect LM Studio".into(), Act::LmStudio));
            }
            if items.is_empty() {
                return Ok(());
            }
            let names: Vec<String> = items.iter().map(|(n, _)| n.clone()).collect();
            let Some(i) = choose(&self.p.bold("What next?"), &names) else { return Ok(()) };
            let done = match &items[i].1 {
                Act::Start => {
                    eprintln!("{}", self.p.dim("Starting Ollama…"));
                    self.api.post::<Value>("/v1/local-models/start", json!({})).await.map(|_| ())
                }
                Act::Use(n) => self.set_up(n).await,
                Act::Remove(n) => self.remove(n, false).await,
                Act::Download => match answer("Model name (from the list, or ollama.com): ").filter(|n| !n.is_empty()) {
                    Some(n) => self.pull(&n).await,
                    None => Ok(()),
                },
                Act::LmStudio => self.api.post::<Value>("/v1/local-models/lmstudio", json!({})).await.map(|_| eprintln!("Connected.")),
            };
            if let Err(e) = done {
                eprintln!("{}", self.p.red(&e.to_string()));
            }
        }
    }

    async fn check(&self, name: &str) -> Result<()> {
        let v: Value = self.api.get(&format!("/v1/local-models/check?name={}", enc(name))).await?;
        println!("{}  {}  {}", v["name"].as_str().unwrap_or(name), gb(&v["size"]), self.fit(&v["fit"]));
        if let Some(why) = v["problem"].as_str() {
            bail!("{why}");
        }
        Ok(())
    }

    async fn pull(&self, name: &str) -> Result<()> {
        let v: Value = self.api.post("/v1/local-models/pull", json!({ "name": name })).await?;
        let name = v["name"].as_str().unwrap_or(name).to_string();
        eprintln!("Downloading {name} ({}). Ctrl-C stops; start it again to carry on.", gb(&v["size"]));
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = tokio::signal::ctrl_c() => {
                    let _: Value = self.api.post("/v1/local-models/cancel", json!({ "name": name })).await.unwrap_or_default();
                    eprintln!();
                    bail!("Stopped.");
                }
            }
            let v: Value = self.api.get("/v1/local-models/pulls").await?;
            let Some(x) = v.as_array().into_iter().flatten().find(|x| x["name"] == name.as_str()).cloned() else { bail!("the download is gone") };
            match x["state"].as_str() {
                Some("done") => break,
                Some("failed") => {
                    eprintln!();
                    return Err(anyhow!("{}", x["error"].as_str().unwrap_or("The download failed.")));
                }
                _ => {
                    if std::io::stderr().is_terminal() {
                        eprint!("\r  {} of {}   ", gb(&x["got"]), gb(&x["total"]));
                        let _ = std::io::stderr().flush();
                    }
                }
            }
        }
        eprintln!("\nDownloaded.");
        self.set_up(&name).await
    }

    async fn set_up(&self, name: &str) -> Result<()> {
        eprintln!("{}", self.p.dim("Setting it up…"));
        let v: Value = self.api.post("/v1/local-models/use", json!({ "name": name })).await?;
        println!("{}", self.p.green(&format!("{name} is ready ({}K). Use it: cnsecurity chat --model {}", v["window"].as_u64().unwrap_or(0) / 1024, v["model_key"].as_str().unwrap_or(""))));
        Ok(())
    }

    async fn remove(&self, name: &str, yes: bool) -> Result<()> {
        if !yes && !answer(&format!("Delete {name} from this computer? It can't be undone. [y/N] ")).is_some_and(|a| a.eq_ignore_ascii_case("y")) {
            eprintln!("Kept.");
            return Ok(());
        }
        let _: Value = self.api.post("/v1/local-models/remove", json!({ "name": name })).await?;
        eprintln!("Deleted.");
        Ok(())
    }
}

enum Act {
    Start,
    Use(String),
    Remove(String),
    Download,
    LmStudio,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Value {
        json!({"default": "cyberneurova/a", "default_name": "Pro", "default_ready": true,
            "cyberneurova": [{"id": "cyberneurova/a", "name": "Pro"}, {"id": "cyberneurova/b", "name": "Fast"}],
            "providers": [{"provider_name": "Ollama (this computer)", "models": [{"key": "ollama:cnsecurity/q:8b", "id": "cnsecurity/q:8b", "name": "q:8b"}]},
                          {"provider_name": "OpenAI", "models": [{"key": "openai:m1", "id": "m1", "name": null}, {"key": "openai:m2", "id": "m2", "name": null}]}]})
    }

    #[test]
    fn models_are_listed_once_and_grouped() {
        let l = choices(&sample());
        assert_eq!(l.len(), 5);
        assert_eq!((l[0].0.as_deref(), l[0].1.as_str()), (None, "Pro (default)"));
        let lines = list_lines(&Paint::plain(), &l);
        assert_eq!(lines[0], "CyberNeurova");
        assert!(lines.contains(&"Ollama (this computer)".to_string()) && lines.contains(&"    4. m1".to_string()), "{lines:?}");
        let mut none = sample();
        none["default_ready"] = json!(false);
        assert_eq!(choices(&none).len(), 3, "CyberNeurova's aren't offered when they can't run");
    }

    #[test]
    fn a_model_is_picked_by_number_key_or_name() {
        let l = choices(&sample());
        assert_eq!(pick(&l, "2").unwrap(), 1);
        assert_eq!(pick(&l, "openai:m2").unwrap(), 4);
        assert_eq!(pick(&l, "fast").unwrap(), 1);
        assert_eq!(pick(&l, "q:8b").unwrap(), 2);
        assert!(pick(&l, "openai").is_err(), "two match");
        assert!(pick(&l, "zzz").is_err());
    }
}

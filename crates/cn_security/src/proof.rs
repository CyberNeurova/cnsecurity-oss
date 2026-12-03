//! Proof a finding can't make up: text the run's tools really returned.
//!
//! A finding is recorded only with a `proof_quote` copied exactly from
//! something this run observed: a command's output, a captured response, a
//! file it read, a recon result. The host feeds [`RunProof`] every tool result
//! as it happens ([`RunProof::record`]) and can let it look in the run's
//! captured traffic ([`TrafficLookup`]); `FindingsWrite` asks it where a quote
//! is ([`RunProof::locate`]) and refuses a finding whose quote isn't anywhere.
//!
//! What never counts as proof: text the model wrote itself. Files the run
//! wrote (and reads of them), notes, views, charts and reports are not kept,
//! and a quote that is only in a command that made no request (`echo "SQL
//! error"`) is refused.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use cn_core::engine::ToolDetail;

use crate::findings::MIN_QUOTE_CHARS;

/// Most text kept per run for checking quotes; the oldest goes first.
const MAX_BYTES: usize = 8 * 1024 * 1024;

/// Text with every run of whitespace made one space: a quote copied from a
/// wrapped or indented output still matches.
pub fn squash(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The run's captured traffic, as the host keeps it: each response as text
/// (headers and body).
pub trait TrafficLookup: Send + Sync {
    /// The response to request `n`, when it was captured.
    fn response(&self, n: u64) -> Option<String>;
    /// Every captured response, newest last.
    fn responses(&self) -> Vec<(u64, String)>;
}

/// Where a quote was found, or why it wasn't.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    pub verified: bool,
    /// For a person: where it is ("the output of `nmap -sV …`") or why not.
    pub reason: String,
    /// The captured request it is in, when it is in one.
    pub request: Option<u64>,
}

struct Item {
    /// What returned it, for a person: "ShellExec: nmap -sV x", "FileRead: app.py".
    label: String,
    /// The command that produced it, when one did (checked for echoes).
    command: Option<String>,
    text: String,
}

#[derive(Default)]
struct Outputs {
    items: Vec<Item>,
    bytes: usize,
    /// Files the run wrote: reading them back is not proof.
    written: HashSet<String>,
}

/// One run's observed output, for checking findings' quotes.
#[derive(Default)]
pub struct RunProof {
    outputs: Mutex<Outputs>,
    traffic: Mutex<Option<Arc<dyn TrafficLookup>>>,
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { format!("{}…", s.chars().take(max).collect::<String>()) }
}

/// Whether a command sends a request anywhere (so text from it can come back
/// in its output legitimately, like a reflected payload).
fn makes_request(command: &str) -> bool {
    command.contains("://") || ["curl ", "wget ", "nc ", "ncat ", "httpx", "nmap", "nuclei", "ffuf", "sqlmap", "openssl s_client", "dig ", "nslookup"]
        .iter()
        .any(|w| command.contains(w))
}

impl std::fmt::Debug for RunProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let o = self.outputs.lock().unwrap();
        f.debug_struct("RunProof").field("items", &o.items.len()).field("bytes", &o.bytes).finish()
    }
}

impl RunProof {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Let quotes be found in the run's captured traffic too.
    pub fn set_traffic(&self, t: Arc<dyn TrafficLookup>) {
        *self.traffic.lock().unwrap() = Some(t);
    }

    fn push(&self, label: String, command: Option<String>, text: String) {
        if text.trim().is_empty() {
            return;
        }
        let mut o = self.outputs.lock().unwrap();
        o.bytes += text.len();
        o.items.push(Item { label, command, text });
        while o.bytes > MAX_BYTES && o.items.len() > 1 {
            let gone = o.items.remove(0);
            o.bytes -= gone.text.len();
        }
    }

    /// Keep what a finished tool call returned, when it is something the run
    /// observed (not something the model wrote).
    pub fn record(&self, tool: &str, detail: Option<&ToolDetail>) {
        let Some(d) = detail else { return };
        match d {
            ToolDetail::Diff { path, .. } => {
                self.outputs.lock().unwrap().written.insert(path.clone());
            }
            ToolDetail::FileRead { path, content } => {
                if self.outputs.lock().unwrap().written.contains(path) {
                    return;
                }
                self.push(format!("{tool}: {}", clip(path, 120)), None, content.clone());
            }
            ToolDetail::Output { command, stdout, stderr, .. } => {
                self.push(format!("{tool}: {}", clip(command, 120)), Some(command.clone()), format!("{stdout}\n{stderr}"));
            }
            ToolDetail::Listing { target, content } => self.push(format!("{tool}: {}", clip(target, 120)), None, content.clone()),
            ToolDetail::Data { content } => self.push(tool.to_string(), None, content.clone()),
            ToolDetail::Site { url, title } => self.push(format!("{tool}: {}", clip(url, 120)), None, title.clone()),
            // Written by the model, or nothing observed: never proof.
            _ => {}
        }
    }

    /// Where `quote` is in what this run observed. `request` names the
    /// captured request the agent says holds it (looked at first).
    pub fn locate(&self, quote: &str, request: Option<u64>) -> Located {
        let q = squash(quote);
        let no = |reason: String| Located { verified: false, reason, request: None };
        if q.chars().count() < MIN_QUOTE_CHARS {
            return no(format!("the quote is shorter than {MIN_QUOTE_CHARS} characters, too short to prove anything"));
        }
        let traffic = self.traffic.lock().unwrap().clone();
        if let (Some(n), Some(t)) = (request, traffic.as_ref()) {
            if t.response(n).is_some_and(|r| squash(&r).contains(&q)) {
                return Located { verified: true, reason: format!("in the response to request #{n}"), request: Some(n) };
            }
        }
        let mut echoed = None;
        {
            let o = self.outputs.lock().unwrap();
            for it in o.items.iter().rev() {
                if !squash(&it.text).contains(&q) {
                    continue;
                }
                if let Some(cmd) = &it.command {
                    if squash(cmd).contains(&q) && !makes_request(cmd) {
                        echoed = Some(it.label.clone());
                        continue;
                    }
                }
                return Located { verified: true, reason: format!("in the output of {}", it.label), request: None };
            }
        }
        if let Some(t) = traffic {
            if let Some((n, _)) = t.responses().into_iter().rev().find(|(_, r)| squash(r).contains(&q)) {
                return Located { verified: true, reason: format!("in the response to request #{n}"), request: Some(n) };
            }
        }
        match echoed {
            Some(label) => no(format!("the quote is only in a command you ran ({label}) that made no request: printing text proves nothing")),
            None => {
                let mut reason = "the quote isn't in anything this run's tools returned (command output, a captured response, a file read or a recon result)".to_string();
                if let Some(line) = self.nearest(&q) {
                    reason.push_str(&format!("; the closest text the run saw is {line:?}: copy from that, exactly"));
                }
                no(reason)
            }
        }
    }

    /// The observed line sharing the longest opening run of words with `q`
    /// (at least three), for a quote the model paraphrased.
    fn nearest(&self, q: &str) -> Option<String> {
        let words: Vec<&str> = q.split(' ').collect();
        let o = self.outputs.lock().unwrap();
        let mut texts: Vec<String> = o.items.iter().rev().map(|it| it.text.clone()).collect();
        drop(o);
        if let Some(t) = self.traffic.lock().unwrap().as_ref() {
            texts.extend(t.responses().into_iter().rev().map(|(_, r)| r));
        }
        for n in (3..words.len()).rev() {
            let prefix = words[..n].join(" ");
            for text in &texts {
                if let Some(line) = text.lines().find(|l| squash(l).contains(&prefix)) {
                    return Some(clip(line.trim(), 200));
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;
    impl TrafficLookup for Fake {
        fn response(&self, n: u64) -> Option<String> {
            (n == 3).then(|| "HTTP/1.1 500\n\nYou have an error in your SQL syntax near '1''".to_string())
        }
        fn responses(&self) -> Vec<(u64, String)> {
            vec![(3, self.response(3).unwrap()), (4, "Set-Cookie: session=abc123; Path=/".into())]
        }
    }

    #[test]
    fn a_paraphrased_quote_is_shown_the_real_line() {
        let p = RunProof::new();
        p.record("ShellExec", Some(&ToolDetail::Output {
            command: "curl -s https://shop.test/api/users/2".into(), exit_code: Some(0),
            stdout: "{\"id\":2}\nUser account balance is 4,210.55 USD for alice\n".into(), stderr: String::new(),
        }));
        let at = p.locate("User account balance is 4210 for alice", None);
        assert!(!at.verified);
        assert!(at.reason.contains("User account balance is 4,210.55 USD for alice"), "{}", at.reason);
        assert!(!p.locate("nothing like this was seen anywhere", None).reason.contains("closest"));
    }

    #[test]
    fn only_what_the_run_observed_proves_a_finding() {
        let p = RunProof::new();
        p.record("ShellExec", Some(&ToolDetail::Output {
            command: "nmap -sV 10.0.0.5".into(), exit_code: Some(0),
            stdout: "22/tcp open  ssh     OpenSSH 7.2p2 Ubuntu\n80/tcp open http".into(), stderr: String::new(),
        }));
        p.record("FileWrite", Some(&ToolDetail::Diff { path: "notes.md".into(), old: String::new(), new: "Critical RCE confirmed".into() }));
        p.record("FileRead", Some(&ToolDetail::FileRead { path: "notes.md".into(), content: "Critical RCE confirmed".into() }));
        p.record("FileRead", Some(&ToolDetail::FileRead { path: "src/db.py".into(), content: "q = \"SELECT * FROM users WHERE id=\" + uid".into() }));
        p.record("ShellExec", Some(&ToolDetail::Output {
            command: "echo 'admin password: hunter22'".into(), exit_code: Some(0), stdout: "admin password: hunter22".into(), stderr: String::new(),
        }));
        p.record("ShellExec", Some(&ToolDetail::Output {
            command: "curl -s 'https://x.test/?q=<svg/onload=alert(1)>'".into(), exit_code: Some(0),
            stdout: "<p>Results for <svg/onload=alert(1)></p>".into(), stderr: String::new(),
        }));

        let ok = p.locate("OpenSSH   7.2p2\n Ubuntu", None);
        assert!(ok.verified && ok.reason.contains("nmap -sV"), "{ok:?}");
        assert!(p.locate("WHERE id=\" + uid", None).verified, "a source file read is evidence");
        assert!(!p.locate("Critical RCE confirmed", None).verified, "a file the run wrote is not");
        let echo = p.locate("admin password: hunter22", None);
        assert!(!echo.verified && echo.reason.contains("printing text"), "{echo:?}");
        assert!(p.locate("<svg/onload=alert(1)>", None).verified, "a payload a request got back is");
        assert!(!p.locate("Apache/2.4.49 vulnerable", None).verified, "made up");
        assert!(!p.locate("ssh", None).verified, "too short");

        p.set_traffic(Arc::new(Fake));
        let r = p.locate("error in your SQL syntax", Some(3));
        assert_eq!((r.verified, r.request), (true, Some(3)));
        let r = p.locate("session=abc123", Some(3));
        assert_eq!((r.verified, r.request), (true, Some(4)), "found in another request: that one is named");
    }
}

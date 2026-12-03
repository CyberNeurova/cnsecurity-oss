//! Follow runs from the CyberNeurova phone app, through CyberNeurova's relay
//! (the "bot section": phone → CyberNeurova's server → this computer). The
//! local app only, and
//! only while it is signed in: the relay knows the person by their account.
//!
//! Each run gets a session room. Into it go the run's start, its phases and
//! goals, its high and critical findings, "waiting for your approval" when a
//! card opens, and how it ended; the phone's pushes come from those room
//! events. From the phone, **Stop** (`cancel`) ends the run.
//!
//! Approving or answering from the phone waits for the relay's approval block
//! format (`BOT_SECTION_API.md` §5b, not yet in hand): such a command is
//! answered as not supported yet, and the card stays open in the app. The
//! phone never starts a run, and nothing from it bypasses approvals.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use cn_core::api::botsection;

/// This computer's id for the relay, made once and kept in the app's home.
pub fn device_id(home: Option<&std::path::Path>) -> String {
    let make = || format!("cnsecurity-{}", uuid::Uuid::new_v4().simple());
    let Some(home) = home else { return make() };
    let path = home.join("device_id");
    if let Ok(id) = std::fs::read_to_string(&path) {
        let id = id.trim().to_string();
        if !id.is_empty() {
            return id;
        }
    }
    let id = make();
    let _ = std::fs::create_dir_all(home);
    let _ = std::fs::write(&path, &id);
    id
}

/// What to post for one run event, if anything.
pub fn line_for(event: &serde_json::Value) -> Option<String> {
    let s = |k: &str| event.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_string();
    match event.get("type").and_then(|t| t.as_str())? {
        "phase" => match s("name").as_str() {
            "plan" => Some("Planning the work.".into()),
            "verify" => Some("Checking the results.".into()),
            "report" => Some("Writing the report.".into()),
            _ => None,
        },
        "goal" => Some(format!(
            "Goal {} of {}: {}",
            event.get("index").and_then(|v| v.as_u64()).map_or(0, |i| i + 1),
            event.get("total").and_then(|v| v.as_u64()).unwrap_or(0),
            s("title").chars().take(200).collect::<String>()
        )),
        "approval" => Some(format!(
            "Waiting for you: {}\nAnswer it in CN Security on your computer.",
            s("summary").chars().take(400).collect::<String>()
        )),
        "done" => Some("Finished. The report is ready in CN Security.".into()),
        "error" => Some(format!("Stopped: {}", s("message").chars().take(300).collect::<String>())),
        _ => None,
    }
}

/// A new high or critical finding, as a line.
pub fn finding_line(f: &serde_json::Value) -> Option<String> {
    let sev = f.get("severity").and_then(|v| v.as_str())?.to_ascii_lowercase();
    if sev != "high" && sev != "critical" {
        return None;
    }
    let title = f.get("title").and_then(|v| v.as_str()).unwrap_or("a finding");
    Some(format!("{} finding: {}", if sev == "critical" { "Critical" } else { "High" }, title.chars().take(200).collect::<String>()))
}

/// Everything the relay needs about one run.
pub struct RunLink {
    pub device: String,
    pub run: String,
    pub title: String,
    pub project: String,
    pub dir: std::path::PathBuf,
    pub cancel: Arc<AtomicBool>,
    /// Hands a note from the phone to the run (`POST …/notes` does the same).
    pub note: NoteSink,
}

/// Gives the run a note; `Err` says why it wasn't taken.
pub type NoteSink = Arc<dyn Fn(&str) -> Result<(), String> + Send + Sync>;

/// The text of a phone command: a string payload, or its `text`/`message`.
fn command_text(payload: &serde_json::Value) -> Option<String> {
    let t = match payload {
        serde_json::Value::String(s) => s.clone(),
        v => ["text", "message", "content"].iter().find_map(|k| v.get(*k).and_then(|x| x.as_str()).map(str::to_string))?,
    };
    Some(t).filter(|t| !t.trim().is_empty())
}

/// Follow one run in its room until it ends. Errors are logged, never fatal:
/// the run goes on whether or not the phone can see it.
pub async fn follow(link: RunLink, events: (Vec<Arc<str>>, tokio::sync::broadcast::Receiver<Arc<str>>)) {
    let room = match botsection::create_session_room(&link.device, &format!("cnsecurity:{}", link.run), Some(&link.title), Some(&link.project)).await {
        Ok(r) => r.room_id,
        Err(e) => {
            log::warn!("[relay] no room for run {}: {e:?}", link.run);
            return;
        }
    };
    let agent = "cnsecurity";
    let say = |text: String| {
        let room = room.clone();
        async move {
            if let Err(e) = botsection::post_agent_block(&room, "text", &text, agent, "CN Security").await {
                log::debug!("[relay] post failed: {e:?}");
            }
        }
    };
    say(format!("Started: {}", link.title)).await;
    let (_past, mut rx) = events;
    let mut seen_findings = crate::project_api::findings_count(&link.dir);
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    let mut beats = 0u32;
    loop {
        tokio::select! {
            ev = rx.recv() => {
                let Ok(ev) = ev else { break };
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&ev) else { continue };
                let end = matches!(v.get("type").and_then(|t| t.as_str()), Some("done" | "error"));
                if let Some(line) = line_for(&v) {
                    say(line).await;
                }
                if end {
                    break;
                }
            }
            _ = tick.tick() => {
                // The phone's commands: Stop ends the run; the rest wait for the approval format.
                if let Ok(cmds) = botsection::claim_commands(&room, &link.device, 5).await {
                    for c in cmds {
                        let (status, error) = match c.kind.as_str() {
                            "cancel" => {
                                link.cancel.store(true, Ordering::SeqCst);
                                say("Stopping, as asked from your phone.".into()).await;
                                ("done", None)
                            }
                            // A message while it works: a note for the whole run.
                            "steer" => match command_text(&c.payload).map(|t| (link.note)(&t)) {
                                Some(Ok(())) => {
                                    say("Got your note: the run takes it from here.".into()).await;
                                    ("done", None)
                                }
                                Some(Err(_)) => ("failed", Some("the run couldn't take that note")),
                                None => ("failed", Some("the message was empty")),
                            },
                            _ => ("failed", Some("not supported from the phone yet: answer it in CN Security")),
                        };
                        let _ = botsection::complete_command(&c.command_id, status, None, error).await;
                    }
                }
                // New high and critical findings.
                let (now, new) = crate::project_api::findings_since(&link.dir, seen_findings);
                seen_findings = now;
                for f in new.iter().filter_map(finding_line) {
                    say(f).await;
                }
                // Presence: online while a run is going.
                beats += 1;
                if beats % 6 == 1 {
                    let _ = botsection::post_presence(&link.device, "executor", "online", Some(&["cnsecurity"])).await;
                }
            }
        }
    }
}

/// Start following `link` when the relay can be used (signed in).
pub fn spawn_if_signed_in(signin: Option<&Arc<crate::signin::SignIn>>, link: RunLink, events: (Vec<Arc<str>>, tokio::sync::broadcast::Receiver<Arc<str>>)) {
    if signin.is_some_and(|s| s.signed_in()) {
        tokio::spawn(follow(link, events));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn what_goes_to_the_phone() {
        assert_eq!(line_for(&json!({"type": "phase", "name": "plan"})).as_deref(), Some("Planning the work."));
        assert_eq!(line_for(&json!({"type": "phase", "name": "execute"})), None);
        assert_eq!(line_for(&json!({"type": "goal", "index": 0, "total": 3, "title": "Map the site"})).as_deref(), Some("Goal 1 of 3: Map the site"));
        assert!(line_for(&json!({"type": "approval", "summary": "Run nmap on x"})).unwrap().starts_with("Waiting for you: Run nmap on x"));
        assert!(line_for(&json!({"type": "done", "reply": "x"})).is_some());
        assert_eq!(line_for(&json!({"type": "delta", "text": "token"})), None, "no token stream");
        assert_eq!(line_for(&json!({"type": "tool_started", "name": "Shell"})), None, "no step-by-step noise");
        assert_eq!(finding_line(&json!({"severity": "High", "title": "SQLi"})).as_deref(), Some("High finding: SQLi"));
        assert_eq!(finding_line(&json!({"severity": "low", "title": "x"})), None);
    }

    #[test]
    fn the_device_id_is_kept() {
        let dir = std::env::temp_dir().join(format!("cn_relay_{}", uuid::Uuid::new_v4()));
        let a = device_id(Some(&dir));
        assert_eq!(device_id(Some(&dir)), a);
        assert!(a.starts_with("cnsecurity-"));
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod relay_flow_tests {
    use super::*;
    use std::sync::Mutex;

    /// A fake relay (CyberNeurova's bot proxy): records each request; the first
    /// command claim hands back a Stop from the phone.
    async fn fake_relay() -> (String, Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let seen = Arc::new(Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let log = seen.clone();
        tokio::spawn(async move {
            let mut claimed = false;
            while let Ok((mut sock, _)) = listener.accept().await {
                // The whole request: the headers, then as much body as they say
                // (it can come in a later packet than the headers).
                let mut got: Vec<u8> = Vec::new();
                let mut buf = vec![0u8; 16384];
                loop {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got).to_string();
                    let Some(end) = text.find("\r\n\r\n") else {
                        if n == 0 { break } else { continue }
                    };
                    let want = text[..end]
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").and_then(|v| v.trim().parse::<usize>().ok()))
                        .unwrap_or(0);
                    if n == 0 || got.len() >= end + 4 + want {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&got).to_string();
                log.lock().unwrap().push(req.clone());
                let line = req.lines().next().unwrap_or("").to_string();
                let body = if line.contains("/commands/claim") {
                    if claimed {
                        r#"{"commands":[]}"#.to_string()
                    } else {
                        claimed = true;
                        r#"{"commands":[{"commandId":"c1","roomId":"room-1","kind":"cancel","payload":{}},{"commandId":"c2","roomId":"room-1","kind":"approve","payload":{}},{"commandId":"c3","roomId":"room-1","kind":"steer","payload":{"text":"skip /admin"}}]}"#.to_string()
                    }
                } else if line.contains("/messages") {
                    r#"{"message":{"messageId":"m","roomId":"room-1","seq":1}}"#.to_string()
                } else if line.contains("/rooms") {
                    r#"{"room":{"roomId":"room-1","type":"session"}}"#.to_string()
                } else if line.contains("/commands/") {
                    r#"{"command":{"commandId":"c1","roomId":"room-1","kind":"cancel"}}"#.to_string()
                } else if line.contains("/presence") {
                    r#"{"presence":{"deviceId":"d","status":"online"}}"#.to_string()
                } else {
                    "{}".to_string()
                };
                let resp = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (base, seen)
    }

    #[tokio::test]
    async fn a_run_is_followed_and_stopped_from_the_phone() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (base, seen) = fake_relay().await;
        botsection::set_host_account(&base, Arc::new(|| Box::pin(async { Ok("cnat_test".to_string()) })));
        let dir = std::env::temp_dir().join(format!("cn_relay_run_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = tokio::sync::broadcast::channel::<Arc<str>>(16);
        let notes = cn_core::mission::MissionNotes::new();
        let sink_notes = notes.clone();
        let note: NoteSink = Arc::new(move |t: &str| sink_notes.push(t).map(|_| ()));
        let link = RunLink { device: "dev-1".into(), run: "run1".into(), title: "Test the shop".into(), project: "shop".into(), dir: dir.clone(), cancel: cancel.clone(), note };
        let task = tokio::spawn(follow(link, (Vec::new(), rx)));
        // The receiver is subscribed already: events sent now aren't lost.
        tx.send(r#"{"type":"goal","id":"g1","title":"Map the site","index":0,"total":2}"#.into()).unwrap();
        tx.send(r#"{"type":"approval","id":"a1","kind":"approval","tool":"Shell","summary":"Run nmap","options":[]}"#.into()).unwrap();
        // The first tick claims the phone's commands. Wait for what they do,
        // not a fixed time: each step is its own request, slow in a busy run.
        let handled = || cancel.load(Ordering::SeqCst) && !notes.all().is_empty();
        let started = std::time::Instant::now();
        while !handled() && started.elapsed() < Duration::from_secs(20) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(cancel.load(Ordering::SeqCst), "Stop from the phone stops the run");
        assert_eq!(notes.all(), vec!["skip /admin"], "a message from the phone is a note for the run");
        // The note's reply and the commands' completions are posted after the note lands.
        let posted = |text: &str| seen.lock().unwrap().iter().any(|r| r.contains(text));
        while !(posted("Got your note") && posted("not supported from the phone yet")) && started.elapsed() < Duration::from_secs(20) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        tx.send(r#"{"type":"done","reply":"ok"}"#.into()).unwrap();
        tokio::time::timeout(Duration::from_secs(20), task).await.unwrap().unwrap();
        botsection::clear_host_account();

        let reqs = seen.lock().unwrap().clone();
        let all = reqs.join("\n");
        assert!(all.contains("POST /api/oauth/v1/bot/rooms "), "the room is made through the account proxy");
        assert!(all.to_ascii_lowercase().contains("authorization: bearer cnat_test"));
        assert!(all.contains(r#""sourceChatId":"cnsecurity:run1""#) && all.contains(r#""type":"session""#));
        for text in ["Started: Test the shop", "Goal 1 of 2: Map the site", "Waiting for you: Run nmap", "Stopping, as asked from your phone.", "Got your note", "Finished."] {
            assert!(all.contains(text), "posted {text:?}");
        }
        assert!(all.contains(r#""status":"done""#), "the Stop is reported done");
        assert!(all.contains("not supported from the phone yet"), "an approve is answered as not supported yet");
        let _ = std::fs::remove_dir_all(dir);
    }
}

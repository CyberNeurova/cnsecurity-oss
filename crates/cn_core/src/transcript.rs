//! Local full-fidelity transcript cache — the agent's memory of its own work.
//!
//! # Why this exists
//!
//! The cloud is the source of truth for a chat's *conversation*, and its history
//! is text: [`crate::chat::types::ChatRole`] is `{User, Assistant, System}`. There
//! is no tool role, because the server stores what the user reads.
//!
//! The agent needs strictly more than that. Within a run, [`crate::engine::run_headless`]
//! keeps a complete conversation — assistant turns carrying `tool_calls`, and the
//! `tool` messages holding every result: file contents it read, command output,
//! search hits. That is what lets it act. It is returned as
//! [`crate::engine::HeadlessOutcome::messages`].
//!
//! Before this module, the desktop host dropped it and rebuilt the next turn's
//! context from cloud text alone. So from message two onward the agent was handed
//! its own prose summaries and nothing else: no record of what it had read, run,
//! or changed — and no evidence of whether its last edit actually landed.
//!
//! Measured live (`engine::tests::live_tool_amnesia_across_turns`, same model,
//! same second turn, only the seed differing):
//!
//! ```text
//! turn 1           : [FileRead(ok=true)]
//! turn 2 FULL seed : [FileEdit(ok=true)]                                   1 call
//! turn 2 TEXT seed : [FileEdit(ok=false), Glob(ok=false), Glob(ok=true),
//!                     FileEdit(ok=true), FileRead(ok=true), Grep(ok=true)] 6 calls, 2 failures
//! ```
//!
//! Six times the work and two hard failures for one rename — a blind edit that
//! fails, two gropes for the file, then re-reading and grepping to check its own
//! work. That is the "it goes into loops" and "it says it's done but the bug is
//! still there" report, in one trace.
//!
//! # What it is
//!
//! One JSON file per chat under `cache_dir()/transcripts/`, holding the last run's
//! `messages`. It is a CACHE, deliberately: the cloud still owns the conversation,
//! so losing this directory costs the agent its working memory of a chat but never
//! the chat itself — the host falls back to the text rebuild. That also keeps it
//! honest about a chat continued on another device, which [`reconcile`] detects and
//! declines rather than seeding a divergent history.
//!
//! Tool results are capped on write ([`MAX_TOOL_CHARS`], [`MAX_FILE_BYTES`]): these
//! hold file contents, so an uncapped transcript would grow without bound on disk.

use std::path::PathBuf;

use crate::auth::inference::ChatMessage;

const MAX_TOOL_CHARS: usize = 16_000;

/// Hard ceiling on one chat's transcript file. Past this the OLDEST turns are
/// dropped (keeping the system message), since recent context is what the next
/// turn needs — and the engine trims from the same end when it packs a request.
const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;

/// `cache_dir()/transcripts/` — created on demand. `None` when the OS can't
/// resolve a cache directory, in which case caching is simply skipped.
fn transcripts_dir() -> Option<PathBuf> {
    let dir = crate::paths::cache_dir()?.join("transcripts");
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

/// Path for a chat id, with the id sanitized to a safe filename.
///
/// Chat ids come from the server, so they are not trusted as path components: any
/// character outside `[A-Za-z0-9._-]` is replaced, which also prevents `..` or a
/// separator escaping the cache directory.
fn path_for(chat_id: &str) -> Option<PathBuf> {
    let safe: String = chat_id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .take(128)
        .collect();
    if safe.is_empty() {
        return None;
    }
    Some(transcripts_dir()?.join(format!("{safe}.json")))
}

/// Of [`MAX_TOOL_CHARS`], how much is kept from the END of a long tool result.
const TOOL_TAIL_CHARS: usize = 3_000;

/// Truncate over-long tool results, marking each so the elision is visible to the
/// model rather than looking like a short result.
fn cap_tool_results(messages: &mut [ChatMessage]) {
    for m in messages.iter_mut() {
        if m.role != "tool" {
            continue;
        }
        let Some(content) = m.content.as_mut() else { continue };
        let agents = is_sub_agent_result(content);
        let file = content.starts_with("<tool_result name=\"FileRead\"");
        let max = if agents {
            MAX_AGENT_RESULT_CHARS
        } else if file {
            MAX_FILE_READ_CHARS
        } else {
            MAX_TOOL_CHARS
        };
        let n = content.chars().count();
        if n <= max {
            continue;
        }
        let tail_keep = if agents { max / 4 } else { TOOL_TAIL_CHARS };
        let head: String = content.chars().take(max - tail_keep).collect();
        let tail: String = content.chars().skip(n - tail_keep).collect();
        let cut = n - (max - tail_keep) - tail_keep;
        let what = if agents {
            "some sub-agents' results are MISSING here; don't treat them as empty or done, re-run those items"
        } else if file {
            "of this file are NOT in the chat history (the middle of the file). FileRead that part again (offset/limit) before you rely on or describe it"
        } else {
            "cut from the middle in the local transcript cache"
        };
        *content = format!("{head}\n… [truncated: {cut} characters {what}] …\n{tail}");
    }
}

/// Longest FileRead result kept per message. At [`MAX_TOOL_CHARS`] a 14 KB README
/// or a 394-line data model lost its middle on the next turn, which is exactly
/// the part a follow-up question is about (owner's harness log: ~8 files cut in
/// one run, the core definitions among them).
const MAX_FILE_READ_CHARS: usize = 64_000;

const MAX_AGENT_RESULT_CHARS: usize = 96_000;

/// A SpawnAgents / AgentSwarm / Workflow result (as `format_tool_result` writes it).
fn is_sub_agent_result(content: &str) -> bool {
    ["SpawnAgents", "AgentSwarm", "Workflow"]
        .iter()
        .any(|n| content.starts_with(&format!("<tool_result name=\"{n}\"")))
}

/// The text the cloud stores for a user turn that carried `images` images —
/// the typed text plus a `[N image(s)]` marker (the bytes aren't persisted). The
/// host's `persist_turn` and the transcript cache both use this, so a cached turn
/// matches its cloud copy exactly and [`reconcile`] can keep the tool history.
pub fn persisted_user_text(text: &str, images: usize) -> String {
    if images == 0 {
        return text.to_string();
    }
    let marker = format!("[{images} image{}]", if images == 1 { "" } else { "s" });
    if text.trim().is_empty() {
        marker
    } else {
        format!("{text}\n\n{marker}")
    }
}

/// Flatten image turns to their persisted text before caching.
///
/// A user turn with images serializes `content` as the OpenAI content ARRAY, which
/// [`load`] could not read back (`content` deserializes as a string): every chat
/// with an image saved an unreadable cache that was then discarded as "corrupt",
/// so the next turn lost the agent's tool history and re-did work it had already
/// done. The base64 also bloated the file past [`MAX_FILE_BYTES`], dropping older
/// turns. The seed doesn't need the pixels — compaction already folds old images
/// into a note — so the cache keeps the same text the cloud has.
fn flatten_images(messages: &mut [ChatMessage]) {
    for m in messages.iter_mut() {
        if let Some(parts) = m.content_parts.take() {
            let images = parts
                .iter()
                .filter(|p| matches!(p, crate::auth::inference::ContentPart::ImageUrl { .. }))
                .count();
            let text = m.content.take().unwrap_or_default();
            m.content = Some(persisted_user_text(&text, images));
        }
    }
}

/// Drop a trailing assistant turn whose `tool_calls` were never all answered.
///
/// A run that was stopped — or that died mid-iteration — can end with the model
/// having requested tools whose results never arrived. Every OpenAI-shaped backend
/// rejects a conversation containing a `tool_calls` message without a matching
/// `tool` reply for each id, so seeding that back would fail the NEXT send with a
/// 400 the user would read as "the app is broken again". Cutting at the incomplete
/// turn keeps everything that did complete.
fn drop_dangling_tail(messages: &mut Vec<ChatMessage>) {
    loop {
        let Some(idx) = messages.iter().rposition(|m| m.tool_calls.is_some()) else {
            return;
        };
        let expected: Vec<&str> = messages[idx]
            .tool_calls
            .as_ref()
            .map(|calls| calls.iter().map(|c| c.id.as_str()).collect())
            .unwrap_or_default();
        let answered: Vec<&str> = messages[idx + 1..]
            .iter()
            .filter(|m| m.role == "tool")
            .filter_map(|m| m.tool_call_id.as_deref())
            .collect();
        if expected.iter().all(|id| answered.contains(id)) {
            return;
        }
        messages.truncate(idx);
    }
}

/// After dropping oldest turns to fit the size cap, the new front (past the leading
/// system prefix) can be a `role:"tool"` reply whose assistant `tool_calls` turn was
/// just trimmed away. Seeding that back is the same 400 as an orphaned native pair
/// (see the compaction fold boundary) — a `tool` message must follow an assistant
/// with `tool_calls`. Drop the orphaned leading tool messages so the saved history
/// starts clean (G20).
fn drop_leading_orphan_tools(messages: &mut Vec<ChatMessage>) {
    // Skip the leading system prefix (system prompt + optional compaction summary).
    let mut i = 0;
    while i < messages.len() && messages[i].role == "system" {
        i += 1;
    }
    drop_orphan_tools_at(messages, i);
}

fn drop_orphan_tools_at(messages: &mut Vec<ChatMessage>, at: usize) {
    while at < messages.len() && messages[at].role == "tool" {
        messages.remove(at);
    }
}

/// What a user Stop leaves in the history: the stopped work is CLOSED, not open
/// (mobile bug D — the next message first re-ran the stopped task, writing the
/// files the user had just stopped). An explicit "continue" still resumes it.
pub const STOPPED_NOTE: &str =
    "I stopped there because you asked me to. I won't pick that work back up unless you ask me to continue it.";

/// Close a user-stopped run's conversation: cut any half-finished tool call and
/// end on [`STOPPED_NOTE`], so the next turn answers the NEW message only.
pub fn close_stopped(messages: &mut Vec<ChatMessage>) {
    drop_dangling_tail(messages);
    if messages.len() > 1 {
        messages.push(ChatMessage::assistant(STOPPED_NOTE.to_string()));
    }
}

/// Persist a completed run's conversation for this chat, replacing any prior one.
///
/// Best-effort by design — a cache write must never fail a send. Anything that
/// goes wrong (no cache dir, disk full, serialization) is logged and dropped; the
/// next turn falls back to the cloud text rebuild.
pub fn save(chat_id: &str, messages: &[ChatMessage]) {
    if chat_id.trim().is_empty() || messages.is_empty() {
        return;
    }
    let Some(path) = path_for(chat_id) else { return };

    let mut trimmed: Vec<ChatMessage> = messages.to_vec();
    drop_dangling_tail(&mut trimmed);
    flatten_images(&mut trimmed);
    cap_tool_results(&mut trimmed);
    drop_leading_orphan_tools(&mut trimmed);
    if trimmed.len() <= 1 {
        return; // nothing but a system prompt survived — not worth caching
    }

    let json = match fit_file_cap(&mut trimmed, MAX_FILE_BYTES) {
        Ok(j) => j,
        Err(e) => {
            log::warn!("[transcript] serialize failed for {chat_id}: {e}");
            return;
        }
    };
    // Written beside it, then renamed over it: a crash or a full disk
    // mid-write used to leave a truncated file, which `load` then discards
    // (the chat's whole tool history with it).
    let tmp = path.with_extension("json.tmp");
    if let Err(e) = std::fs::write(&tmp, &json).and_then(|()| std::fs::rename(&tmp, &path)) {
        let _ = std::fs::remove_file(&tmp);
        log::warn!("[transcript] write failed for {chat_id}: {e}");
    } else {
        log::info!(
            "[transcript] saved {} messages ({} KB) for chat {chat_id}",
            trimmed.len(),
            json.len() / 1024
        );
    }
}

/// Drop oldest turns (never the leading system message, or a compacted chat's
/// summary) until the serialized list fits `max_bytes`, and return it. The person's
/// last turn stays too: without it [`reconcile`] declines what's left, and the size
/// cap would have cost the whole history, not just its oldest part.
///
/// Sized per message ONCE: re-serializing the whole list after every single removal
/// was quadratic, and a long run at the cap paid it on the async worker at every
/// mid-run checkpoint. The loop below then normally passes first time.
fn fit_file_cap(trimmed: &mut Vec<ChatMessage>, max_bytes: usize) -> serde_json::Result<Vec<u8>> {
    let sizes: Vec<usize> =
        trimmed.iter().map(|m| serde_json::to_vec(m).map_or(0, |v| v.len() + 1)).collect();
    let mut total: usize = sizes.iter().sum::<usize>() + 2;
    let mut first = first_trimmable(trimmed);
    let turn = last_person_turn(trimmed);
    let mut cut = first;
    let mut left = trimmed.len();
    while total > max_bytes && left > first + 1 && cut < trimmed.len() {
        if Some(cut) != turn {
            total -= sizes[cut];
            left -= 1;
        }
        cut += 1;
    }
    if cut > first {
        match turn.filter(|t| (first..cut).contains(t)) {
            Some(t) => {
                let kept = trimmed.remove(t);
                trimmed.drain(first..cut - 1);
                drop_orphan_tools_at(trimmed, first);
                trimmed.insert(first, kept);
                first += 1;
            }
            None => {
                trimmed.drain(first..cut);
                drop_leading_orphan_tools(trimmed);
            }
        }
    }
    loop {
        let json = serde_json::to_vec(&*trimmed)?;
        if json.len() <= max_bytes || trimmed.len() <= first + 1 {
            return Ok(json);
        }
        if last_person_turn(trimmed) == Some(first) {
            first += 1;
            continue;
        }
        trimmed.remove(first);
        // Removing an assistant `tool_calls` turn can leave its tool replies orphaned
        // at the front — drop them so we never persist a wire-invalid head (G20).
        drop_orphan_tools_at(trimmed, first);
    }
}

fn first_trimmable(messages: &[ChatMessage]) -> usize {
    let summary_at_1 = messages
        .get(1)
        .and_then(|m| m.content.as_deref())
        .is_some_and(crate::tools::compaction::is_compaction_summary);
    if summary_at_1 { 2 } else { 1 }
}

/// Load this chat's cached transcript, if one exists and parses.
///
/// A corrupt file is removed rather than retried, so a bad write can't wedge a
/// chat into permanently falling back.
/// Remove a deleted chat's transcript (it stayed on disk after the delete).
pub fn forget(chat_id: &str) {
    if let Some(path) = path_for(chat_id) {
        let _ = std::fs::remove_file(path);
    }
}

pub fn load(chat_id: &str) -> Option<Vec<ChatMessage>> {
    let path = path_for(chat_id)?;
    let bytes = std::fs::read(&path).ok()?;
    match serde_json::from_slice::<Vec<ChatMessage>>(&bytes) {
        Ok(m) if !m.is_empty() => Some(m),
        Ok(_) => None,
        Err(e) => {
            log::warn!("[transcript] corrupt cache for {chat_id} ({e}); discarding");
            let _ = std::fs::remove_file(&path);
            None
        }
    }
}

/// Forget a chat's transcript (chat deleted, or the user cleared the cache).
pub fn clear(chat_id: &str) {
    if let Some(path) = path_for(chat_id) {
        let _ = std::fs::remove_file(path);
    }
}

/// The user turns of a transcript, in order — the fingerprint [`reconcile`] matches
/// against cloud history.
/// A `role:"user"` message the ENGINE wrote, not the person: a markup-path tool
/// result, a corrective nudge (`Continue`, `Verify` — sent as tool results), the
/// `[awareness]` self-check, a `[system]` note, owner guidance, a framed steer, a
/// screenshot handed back as an image, the output-limit nudge. None of these is a
/// turn the cloud knows about. A screenshot counted as one, and a browsing run's
/// history was then cut at its first, or declined outright when it was all a fold's
/// tail still held.
pub fn is_engine_injected(content: &str) -> bool {
    let c = content.trim_start();
    c.starts_with("<tool_result")
        || c.starts_with("[awareness]")
        || c.starts_with("[system]")
        || c.starts_with("[owner guidance")
        || c.starts_with("[The user ")
        || c.starts_with(crate::engine::SCREENSHOT_FOLLOWUP)
        || c.starts_with(crate::engine::SCREENSHOT_RETIRED)
        || c.starts_with(crate::engine::OUTPUT_LIMIT_NUDGE)
}

/// The framings the engine wraps a mid-run message in.
const STEER_OPENINGS: [&str; 3] = [
    "[The user sent this WHILE you were working.",
    "[The user INTERRUPTED you mid-work",
    "[The user ASKED you a question while you were working.",
];

/// What follows the person's words in those framings. More notes can come after it
/// (the state of background agents, a saved turn's image marker), so the last `[`
/// paragraph isn't always this one.
const STEER_CLOSINGS: [&str; 3] = ["\n\n[How to handle it:", "\n\n[If they asked", "\n\n[Answer it directly"];

/// The person's own words inside a mid-run message's framing: what the host
/// saved to the cloud as that turn. `None` for anything else.
pub fn steer_body(content: &str) -> Option<&str> {
    let c = content.trim_start();
    if !STEER_OPENINGS.iter().any(|o| c.starts_with(o)) {
        return None;
    }
    let start = c.find("]\n\n")? + 3;
    let closing = STEER_CLOSINGS.iter().filter_map(|k| c.rfind(k)).max();
    let end = closing.or_else(|| c.rfind("\n\n[")).filter(|&e| e >= start)?;
    Some(c[start..end].trim())
}

/// One of the PERSON's turns in a transcript: index, text, and whether it was
/// sent mid-run.
struct UserTurn<'a> {
    index: usize,
    text: &'a str,
    mid_run: bool,
}

/// The PERSON's turns (engine-injected user messages excluded — mobile 19:15: a
/// `Continue` nudge counted as a turn made reconcile cut the run's whole tool
/// history, and the model then copied its own unbacked "done" prose). A message
/// sent mid-run counts, by its own words: the host saves it as a turn.
fn user_turns(messages: &[ChatMessage]) -> Vec<UserTurn<'_>> {
    messages
        .iter()
        .enumerate()
        .filter(|(_, m)| m.role == "user")
        .filter_map(|(i, m)| {
            let c = m.content.as_deref().unwrap_or("");
            if let Some(body) = steer_body(c) {
                Some(UserTurn { index: i, text: body, mid_run: true })
            } else if is_engine_injected(c) {
                None
            } else {
                Some(UserTurn { index: i, text: c.trim(), mid_run: false })
            }
        })
        .collect()
}

/// Where the person's last turn is in `messages`, if there is one. (The transcript's
/// tool results and nudges are `role:"user"` too.)
pub fn last_person_turn(messages: &[ChatMessage]) -> Option<usize> {
    user_turns(messages).last().map(|t| t.index)
}

/// Walk the transcript's user turns against the cloud's. Returns how many cloud
/// turns matched, and the transcript turn where they parted (`None` = it ran out
/// first, or matched to the end).
///
/// A mid-run message the cloud doesn't have is skipped, not a divergence: chats
/// saved before mid-run messages were saved as turns have them only locally, and
/// treating them as a mismatch would drop the chat's whole tool history.
fn align<'a>(local: &'a [UserTurn<'a>], cloud: &[String]) -> (usize, Option<&'a UserTurn<'a>>) {
    align_from(local, cloud, 0)
}

/// [`align`], but with the transcript starting at cloud turn `start`. Returns how
/// many cloud turns are covered (`start` + those matched).
fn align_from<'a>(local: &'a [UserTurn<'a>], cloud: &[String], start: usize) -> (usize, Option<&'a UserTurn<'a>>) {
    let mut j = start;
    for turn in local {
        if j < cloud.len() && same_user_turn(turn.text, &cloud[j]) {
            j += 1;
        } else if !turn.mid_run {
            return (j, Some(turn));
        }
    }
    (j, None)
}

/// Where the transcript lines up with the cloud. Normally at the start; but a
/// long chat's transcript starts LATER: compaction folded its early turns into a
/// summary (and the 2 MB cap drops the oldest). Matching from cloud turn 0 then
/// failed forever, so after its first compaction a chat lost its tool history
/// on every send (the agent re-read files and re-ran commands) and sent the
/// whole chat as text each time (owner: "after long turns the app starts acting
/// funny"; app.log: "compaction folded 229 messages", then "did not match cloud
/// history" on every later send). Prefers a start that covers the cloud to its
/// end, then the one covering the most.
fn best_alignment<'a>(local: &'a [UserTurn<'a>], cloud: &[String]) -> (usize, Option<&'a UserTurn<'a>>) {
    let at_start = align(local, cloud);
    let complete = |a: &(usize, Option<&UserTurn<'_>>)| a.0 == cloud.len() && a.1.is_none();
    if cloud.is_empty() || complete(&at_start) {
        return at_start;
    }
    // A tail whose only turn was sent mid-run starts at that turn.
    let Some(first) = local.iter().find(|t| !t.mid_run).or(local.first()) else { return at_start };
    let matched_at_start = at_start.0 > 0;
    let mut best = at_start;
    for k in 1..cloud.len() {
        if !same_user_turn(first.text, &cloud[k]) {
            continue;
        }
        let here = align_from(local, cloud, k);
        if complete(&here) {
            return here;
        }
        // A start that matched at all only loses to one that covers the cloud to
        // its end. A compacted tail opening with "continue" also matches a chat's
        // first "continue", and that used to be taken as the alignment.
        if !matched_at_start && here.0 > best.0 {
            best = here;
        }
    }
    best
}

/// Decide whether a cached transcript may be used to seed the next turn, and cut
/// it to match the conversation the user is actually looking at.
///
/// `cloud_user_turns` is what the server says this chat's user messages are —
/// authoritative, because it reflects every device. The local cache is usable only
/// when it is the same conversation:
///
/// - **Cloud has turns the cache doesn't** — the chat continued elsewhere, or the
///   cache is stale. Declines; the caller rebuilds from text.
/// - **A turn's text differs** — divergent history. Declines.
/// - **The cache has extra trailing turns** — "edit & resend" rewound the thread,
///   so the caller truncated cloud history. Cuts the transcript at the same point,
///   dropping the rewound turns *and the tool traffic that belonged to them*.
/// - **Otherwise** — same conversation. Returns it whole.
///
/// The returned transcript keeps element 0 (the system message) as a placeholder;
/// the caller replaces it with a freshly built prompt, since surface, workdir and
/// model can all change between turns.
pub fn reconcile(
    mut local: Vec<ChatMessage>,
    cloud_user_turns: &[String],
) -> Option<Vec<ChatMessage>> {
    if local.is_empty() || local[0].role != "system" {
        return None;
    }
    let local_users = user_turns(&local);
    let (matched, parted) = best_alignment(&local_users, cloud_user_turns);
    if matched < cloud_user_turns.len() {
        return None; // the cloud has turns the cache doesn't, or they differ
    }
    // Rewound: cut everything from the first user turn the cloud no longer has.
    if let Some(turn) = parted {
        let cut = turn.index;
        local.truncate(cut);
    }
    Some(local)
}

/// The openings of the host's continue-after-Stop prompts (`build_resume_prompt`, and
/// `build_agentic_resume_prompt` for Code and Research). The transcript stores THAT
/// as the user turn while the cloud stores what the user typed, so the two must
/// still count as the same turn.
const RESUME_PROMPT_OPENINGS: [&str; 2] =
    ["Your previous reply was cut off mid-output.", "The user stopped your last turn partway"];

/// The host's continue-after-Stop prompt, not words the person typed.
pub(crate) fn is_resume_prompt(content: &str) -> bool {
    RESUME_PROMPT_OPENINGS.iter().any(|o| content.starts_with(o))
}

/// Or that text with its images or length cut down by the budget passes, which
/// happens to a long run's old turns and to the one a fold carries.
fn same_user_turn(local: &str, cloud: &str) -> bool {
    let (local, cloud) = (local.trim(), cloud.trim());
    if local == cloud {
        return true;
    }
    if !is_resume_prompt(local) {
        return crate::tools::compaction::is_shortened_copy(local, cloud);
    }
    let bare = cloud.is_empty()
        || ["continue", "proceed", "keep going", "go on", "resume"].iter().any(|w| cloud.eq_ignore_ascii_case(w));
    bare || local.contains(cloud)
}

/// When [`reconcile`] declines: the cached transcript cut at the first user turn
/// that no longer matches the cloud, and how many leading cloud user turns it
/// covers. The caller rebuilds only the turns after that from text, so a single
/// divergent turn costs that turn's tool traffic, not the whole conversation's.
/// `None` when not even the first turn matches (a different conversation).
pub fn reconcile_prefix(mut local: Vec<ChatMessage>, cloud_user_turns: &[String]) -> Option<(Vec<ChatMessage>, usize)> {
    if local.is_empty() || local[0].role != "system" {
        return None;
    }
    let local_users = user_turns(&local);
    let (matched, parted) = best_alignment(&local_users, cloud_user_turns);
    if matched == 0 {
        return None;
    }
    if let Some(turn) = parted {
        let cut = turn.index;
        local.truncate(cut);
    }
    Some((local, matched))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tool_turn(cmd: &str) -> Vec<ChatMessage> {
        let mut call = ChatMessage::assistant("");
        call.tool_calls = Some(vec![crate::auth::inference::ToolCall {
            id: "c1".into(),
            kind: "function".into(),
            function: crate::auth::inference::ToolCallFunction { name: "ShellExec".into(), arguments: format!("{{\"command\":\"{cmd}\"}}") },
        }]);
        vec![call, ChatMessage::tool("c1", "ok"), ChatMessage::assistant("done")]
    }

    /// The size cap trims after a compacted chat's summary, never the summary.
    #[test]
    fn the_size_cap_never_drops_the_compaction_summary() {
        let summary = crate::tools::compaction::compact_messages(
            &[
                vec![ChatMessage::system("sys")],
                (0..12).map(|k| ChatMessage::user(format!("turn {k} {}", "x".repeat(400)))).collect(),
            ]
            .concat(),
            crate::tools::compaction::CompactionConfig {
                preserve_recent_messages: 2,
                max_estimated_tokens: 50,
                chars_per_token: 4.0,
                llm_summary: false,
            },
        )
        .compacted;
        assert!(crate::tools::compaction::is_compaction_summary(summary[1].content.as_deref().unwrap()));
        assert_eq!(first_trimmable(&summary), 2, "trim starts after the summary");
        let plain = vec![ChatMessage::system("sys"), ChatMessage::user("a"), ChatMessage::user("b")];
        assert_eq!(first_trimmable(&plain), 1);
    }

    #[test]
    fn a_resumed_turn_still_matches_its_cloud_text() {
        let mut local = vec![ChatMessage::system("sys"), ChatMessage::user("build it")];
        local.extend(tool_turn("cargo build"));
        local.push(ChatMessage::user(
            "Your previous reply was cut off mid-output. Between the markers below is EXACTLY what you had \
             produced so far.\n\nAlso apply what the user just asked: use AskUser to pick a colour",
        ));
        local.push(ChatMessage::assistant("Blue"));
        local.push(ChatMessage::user("continue"));
        local.push(ChatMessage::user(
            "Your previous reply was cut off mid-output. Between the markers below is EXACTLY what you had produced so far.",
        ));
        let cloud = vec!["build it".to_string(), "use AskUser to pick a colour".to_string(), "continue".to_string()];
        // The bare "continue" turn was cached as the plain resume prompt…
        let mut l2 = local.clone();
        l2.remove(l2.len() - 2);
        let kept = reconcile(l2, &cloud).expect("resume prompts match the cloud turns they came from");
        assert!(kept.iter().any(|m| m.role == "tool"), "the tool history is kept");
    }

    /// A file read keeps much more than other tool output (a follow-up question is
    /// usually about it), and past that cap says which part to read again.
    #[test]
    fn a_file_read_keeps_its_middle_or_says_to_reread_it() {
        let mid = format!("{}MIDDLE{}", "a".repeat(12_000), "b".repeat(12_000));
        let read = format!("<tool_result name=\"FileRead\" ok=\"true\">
{mid}</tool_result>");
        let huge = format!("<tool_result name=\"FileRead\" ok=\"true\">
{}</tool_result>", "c".repeat(80_000));
        let mut msgs = vec![ChatMessage::system("s"), ChatMessage::tool("c1", read.clone()), ChatMessage::tool("c2", huge)];
        cap_tool_results(&mut msgs);
        assert_eq!(msgs[1].content.as_deref().unwrap(), read, "a 24K file read is kept whole");
        assert!(msgs[2].content.as_deref().unwrap().contains("FileRead that part again"));
    }

    /// A 50-agent swarm result survives the cache whole (it used to lose its middle
    /// agents at 8K and read as complete); an ordinary big result is still capped;
    /// and a sub-agent result past its larger cap says agents are MISSING.
    #[test]
    fn a_swarm_result_keeps_every_agent_through_the_cache() {
        let agents: String = (1..=50).map(|i| format!("<agent id=\"a{i}\">verdict {i}: {}</agent>\n", "x".repeat(760))).collect();
        let swarm = format!("<tool_result name=\"AgentSwarm\" ok=\"true\">\n{agents}</tool_result>");
        assert!(swarm.chars().count() > 38_000);
        let big_read = format!("<tool_result name=\"ShellExec\" ok=\"true\">\n{}</tool_result>", "y".repeat(40_000));
        let huge_swarm = format!("<tool_result name=\"SpawnAgents\" ok=\"true\">\n{}</tool_result>", "z".repeat(200_000));
        let mut msgs = vec![
            ChatMessage::system("s"),
            ChatMessage::tool("c1", swarm.clone()),
            ChatMessage::tool("c2", big_read),
            ChatMessage::tool("c3", huge_swarm),
        ];
        cap_tool_results(&mut msgs);
        let kept = msgs[1].content.as_deref().unwrap();
        assert_eq!(kept, swarm, "every agent's verdict survives");
        assert!(kept.contains("verdict 25:"), "the middle agents too");
        assert!(msgs[2].content.as_deref().unwrap().chars().count() < MAX_TOOL_CHARS + 1_000, "an ordinary result is still capped");
        assert!(msgs[3].content.as_deref().unwrap().contains("MISSING"), "an over-long one says agents are missing");
    }

    /// A turn that really differs costs only what comes after it: the matching
    /// prefix keeps its tool traffic.
    #[test]
    fn a_divergent_turn_keeps_the_matching_prefix() {
        let mut local = vec![ChatMessage::system("sys"), ChatMessage::user("build it")];
        local.extend(tool_turn("cargo build"));
        local.push(ChatMessage::user("typed here"));
        local.push(ChatMessage::assistant("x"));
        let cloud = vec!["build it".to_string(), "typed on the phone".to_string()];
        assert!(reconcile(local.clone(), &cloud).is_none());
        let (prefix, matched) = reconcile_prefix(local.clone(), &cloud).expect("the first turn matches");
        assert_eq!(matched, 1);
        assert!(prefix.iter().any(|m| m.role == "tool"), "the first turn's tool traffic survives");
        assert!(!prefix.iter().any(|m| m.content.as_deref() == Some("typed here")), "the divergent turn is cut");
        // A different conversation altogether: nothing to keep.
        assert!(reconcile_prefix(local, &["something else".to_string()]).is_none());
    }

    /// REGRESSION: a chat with an image saved a transcript cache that couldn't be
    /// read back (content array vs string), so it was discarded as corrupt and the
    /// next turn lost the agent's tool history.
    #[test]
    fn an_image_turn_survives_the_cache_and_still_matches_the_cloud() {
        let png = "data:image/png;base64,".to_string() + &"A".repeat(50_000);
        let mut msgs = vec![
            ChatMessage::system("sys"),
            ChatMessage::user_with_images("what's in this screenshot?", vec![png]),
            ChatMessage::assistant("a login form"),
        ];
        // The raw form really is unreadable as a transcript (the bug).
        let raw = serde_json::to_vec(&msgs).unwrap();
        assert!(String::from_utf8_lossy(&raw).contains("\"image_url\""));

        flatten_images(&mut msgs);
        let json = serde_json::to_vec(&msgs).unwrap();
        assert!(json.len() < 2_000, "the base64 must not be cached (got {} bytes)", json.len());
        let back: Vec<ChatMessage> = serde_json::from_slice(&json).expect("cache must read back");
        assert_eq!(back[1].content.as_deref(), Some("what's in this screenshot?\n\n[1 image]"));

        // …and it matches what the cloud stores, so the tool history is kept.
        let cloud = vec![persisted_user_text("what's in this screenshot?", 1)];
        assert!(reconcile(back, &cloud).is_some(), "reconcile must accept the cached image turn");
    }

    #[test]
    fn content_arrays_are_readable() {
        let m: ChatMessage = serde_json::from_str(
            r#"{"role":"user","content":[{"type":"text","text":"hello"},{"type":"image_url","image_url":{"url":"data:x"}}]}"#,
        )
        .unwrap();
        assert_eq!(m.content.as_deref(), Some("hello"));
        let m: ChatMessage = serde_json::from_str(r#"{"role":"user","content":"plain"}"#).unwrap();
        assert_eq!(m.content.as_deref(), Some("plain"));
        let m: ChatMessage = serde_json::from_str(r#"{"role":"assistant","content":null}"#).unwrap();
        assert_eq!(m.content, None);
    }

    #[test]
    fn a_long_tool_result_keeps_its_head_and_its_tail() {
        // A browser read: page text first, the element list LAST.
        let body = format!("{}\n[25] <input> \"Where from?\"\n[26] <button> \"Search\"", "page text ".repeat(MAX_TOOL_CHARS / 5));
        let mut msgs = vec![ChatMessage::tool("call_1", body)];
        cap_tool_results(&mut msgs);
        let kept = msgs[0].content.as_deref().unwrap();
        assert!(kept.chars().count() < MAX_TOOL_CHARS + 120);
        assert!(kept.starts_with("page text"), "head kept");
        assert!(kept.contains("\"Where from?\"") && kept.ends_with("\"Search\""), "tail (the elements) kept");
        assert!(kept.contains("cut from the middle"));
    }

    #[test]
    fn engine_nudges_are_not_user_turns() {
        // A Continue nudge in the LAST turn: the transcript reconciles WHOLE, tool
        // traffic and final answer included (it used to be cut at the nudge).
        let nudge = "<tool_result name=\"Continue\" ok=\"false\">\n{}\n</tool_result>";
        let local = vec![
            ChatMessage::system("sys".to_string()),
            ChatMessage::user("make tray-1..6".to_string()),
            ChatMessage::assistant("First four are in".to_string()),
            ChatMessage::user(nudge.to_string()),
            ChatMessage::assistant("wrote them".to_string()),
            ChatMessage::user("[awareness] step 3".to_string()),
            ChatMessage::assistant("Done".to_string()),
        ];
        let out = reconcile(local.clone(), &["make tray-1..6".to_string()]).expect("same conversation");
        assert_eq!(out.len(), local.len());
        // A nudge in an EARLIER turn doesn't make the turns disagree either.
        let mut two = local.clone();
        two.push(ChatMessage::user("recreate 1..4".to_string()));
        two.push(ChatMessage::assistant("ok".to_string()));
        let out = reconcile(two.clone(), &["make tray-1..6".to_string(), "recreate 1..4".to_string()]).expect("same");
        assert_eq!(out.len(), two.len());
        // A real rewound turn is still cut.
        let cut = reconcile(two, &["make tray-1..6".to_string()]).expect("rewound");
        assert_eq!(cut.len(), local.len());
    }

    #[test]
    fn a_stopped_run_ends_closed_not_open() {
        // Mobile bug D: the stopped task (half done) must not read as open work.
        let mut msgs = vec![
            ChatMessage::system("sys".to_string()),
            ChatMessage::user("write stop-1..8.md".to_string()),
        ];
        close_stopped(&mut msgs);
        assert_eq!(msgs.last().map(|m| m.role.as_str()), Some("assistant"));
        assert_eq!(msgs.last().and_then(|m| m.content.as_deref()), Some(STOPPED_NOTE));
    }

    fn sys() -> ChatMessage {
        ChatMessage::system("system prompt")
    }
    fn user(t: &str) -> ChatMessage {
        ChatMessage::user(t)
    }
    fn asst(t: &str) -> ChatMessage {
        ChatMessage::assistant(t)
    }
    fn tool(t: &str) -> ChatMessage {
        ChatMessage::tool("call_1", t)
    }

    /// The whole point: tool traffic survives a reconcile, because that is the
    /// context the text rebuild was throwing away.
    #[test]
    fn keeps_tool_traffic_for_a_matching_conversation() {
        let local = vec![sys(), user("read utils.py"), tool("def add(a, b): ..."), asst("It has add and greet.")];
        let out = reconcile(local, &["read utils.py".into()]).expect("should reconcile");
        assert_eq!(out.len(), 4);
        assert!(out.iter().any(|m| m.role == "tool"));
    }

    // REGRESSION (G20): oldest-turn trimming can remove an assistant `tool_calls`
    // turn and leave its tool replies orphaned at the front; re-seeding that is a 400.
    #[test]
    fn drops_orphaned_leading_tool_messages() {
        let mut m = vec![sys(), tool("orphan a"), tool("orphan b"), user("hi"), asst("ok")];
        drop_leading_orphan_tools(&mut m);
        assert_eq!(
            m.iter().map(|x| x.role.as_str()).collect::<Vec<_>>(),
            vec!["system", "user", "assistant"],
            "orphaned leading tool messages are dropped"
        );
        // A tool anchored by a preceding assistant turn is left intact.
        let mut ok = vec![sys(), asst("let me look"), tool("result"), user("thanks")];
        let before = ok.len();
        drop_leading_orphan_tools(&mut ok);
        assert_eq!(ok.len(), before, "an anchored tool is preserved");
    }

    #[test]
    fn declines_when_the_chat_continued_elsewhere() {
        // Cloud knows a second user turn this device never saw.
        let local = vec![sys(), user("first"), asst("ok")];
        assert!(reconcile(local, &["first".into(), "second".into()]).is_none());
    }

    #[test]
    fn declines_a_divergent_history() {
        let local = vec![sys(), user("first"), asst("ok")];
        assert!(reconcile(local, &["something else".into()]).is_none());
    }

    /// "Edit & resend": the user rewound to turn 1, so turn 2 and everything it
    /// did must go — otherwise the model answers with context the user just
    /// deleted, and the edit reads as having done nothing.
    #[test]
    fn truncates_rewound_turns_and_their_tool_traffic() {
        let local = vec![
            sys(),
            user("first"),
            asst("done"),
            user("second"),
            tool("output of the rewound turn"),
            asst("also done"),
        ];
        let out = reconcile(local, &["first".into()]).expect("should reconcile");
        assert_eq!(out.len(), 3);
        assert!(!out.iter().any(|m| m.content.as_deref() == Some("output of the rewound turn")));
    }

    #[test]
    fn declines_a_transcript_with_no_system_message() {
        assert!(reconcile(vec![user("first")], &["first".into()]).is_none());
        assert!(reconcile(vec![], &[]).is_none());
    }

    /// Whitespace differs between what the cloud stores and what was sent; matching
    /// must not be that brittle.
    #[test]
    fn matches_across_incidental_whitespace() {
        let local = vec![sys(), user("  read utils.py  "), asst("ok")];
        assert!(reconcile(local, &["read utils.py".into()]).is_some());
    }

    #[test]
    fn caps_oversized_tool_results_and_marks_the_elision() {
        let mut msgs = vec![tool(&"x".repeat(MAX_TOOL_CHARS + 500))];
        cap_tool_results(&mut msgs);
        let content = msgs[0].content.as_deref().unwrap();
        assert!(content.chars().count() < MAX_TOOL_CHARS + 100);
        assert!(content.contains("truncated"));
    }

    #[test]
    fn caps_multibyte_tool_results_without_panicking() {
        let mut msgs = vec![tool(&"日本語".repeat(MAX_TOOL_CHARS))];
        cap_tool_results(&mut msgs);
        assert!(msgs[0].content.as_deref().unwrap().contains("truncated"));
    }

    #[test]
    fn leaves_short_tool_results_untouched() {
        let mut msgs = vec![tool("small output")];
        cap_tool_results(&mut msgs);
        assert_eq!(msgs[0].content.as_deref(), Some("small output"));
    }

    fn asst_calling(id: &str) -> ChatMessage {
        let mut m = ChatMessage::assistant("");
        m.tool_calls = Some(vec![crate::auth::inference::ToolCall {
            id: id.into(),
            kind: "function".into(),
            function: crate::auth::inference::ToolCallFunction {
                name: "FileRead".into(),
                arguments: "{}".into(),
            },
        }]);
        m
    }

    /// A stopped run can leave a tool request that was never answered. Every
    /// OpenAI-shaped backend 400s on that, so it must not reach the next send.
    #[test]
    fn drops_an_unanswered_tool_request_at_the_tail() {
        let mut msgs = vec![sys(), user("go"), asst_calling("call_1")];
        drop_dangling_tail(&mut msgs);
        assert_eq!(msgs.len(), 2);
        assert!(!msgs.iter().any(|m| m.tool_calls.is_some()));
    }

    #[test]
    fn keeps_a_tool_request_that_was_answered() {
        let mut msgs = vec![sys(), user("go"), asst_calling("call_1"), tool("result"), asst("done")];
        let before = msgs.len();
        drop_dangling_tail(&mut msgs);
        assert_eq!(msgs.len(), before);
    }

    /// Two rounds of tools where only the first completed: cut at the incomplete
    /// one and keep everything before it.
    #[test]
    fn cuts_at_the_first_incomplete_round_keeping_earlier_work() {
        let mut msgs = vec![
            sys(),
            user("go"),
            asst_calling("call_1"),
            tool("first result"),
            asst_calling("call_2"),
        ];
        drop_dangling_tail(&mut msgs);
        assert_eq!(msgs.len(), 4);
        assert_eq!(msgs.last().unwrap().content.as_deref(), Some("first result"));
    }

    /// A server-supplied id must not escape the cache directory.
    #[test]
    fn sanitizes_chat_ids_into_safe_filenames() {
        let Some(p) = path_for("../../etc/passwd") else { return };
        let name = p.file_name().unwrap().to_string_lossy().to_string();
        assert!(!name.contains(".."));
        assert!(!name.contains('/') && !name.contains('\\'));
        assert!(name.ends_with(".json"));
    }

    /// A message sent mid-run is a turn of its own in the cloud now; the cache
    /// matches it by the words inside the engine's framing. An older chat whose
    /// cloud copy lacks it still matches (the message is skipped, not a mismatch).
    #[test]
    fn mid_run_messages_match_the_cloud_with_or_without_them() {
        let framed = "[The user sent this WHILE you were working. Read it before your next step.]\n\nuse the OTHER file\n\n[How to handle it: judge it, then keep moving.]";
        assert_eq!(steer_body(framed), Some("use the OTHER file"));
        assert_eq!(steer_body("[awareness] step 3"), None);
        let local = vec![
            ChatMessage::system("sys"),
            ChatMessage::user("fix the bug"),
            ChatMessage::assistant("looking"),
            ChatMessage::user(framed),
            ChatMessage::assistant("done"),
            ChatMessage::user("thanks"),
            ChatMessage::assistant("welcome"),
        ];
        let with = ["fix the bug".to_string(), "use the OTHER file".to_string(), "thanks".to_string()];
        assert_eq!(reconcile(local.clone(), &with).map(|m| m.len()), Some(7), "saved as a turn");
        let without = ["fix the bug".to_string(), "thanks".to_string()];
        assert_eq!(reconcile(local.clone(), &without).map(|m| m.len()), Some(7), "an older chat");
        // Rewound to before "thanks": cut there, keeping the mid-run message.
        let rewound = ["fix the bug".to_string(), "use the OTHER file".to_string()];
        assert_eq!(reconcile(local, &rewound).map(|m| m.len()), Some(5));
    }

    /// A short tail after a summary often opens with a word the chat also opened
    /// with. That first "continue" isn't where the transcript starts.
    #[test]
    fn a_compacted_tail_isnt_lined_up_with_an_earlier_turn_of_the_same_words() {
        let local = vec![
            ChatMessage::system("sys"),
            ChatMessage::system("[summary]\n\n[/Session compacted]\n"),
            ChatMessage::user("continue"),
            ChatMessage::assistant("did more"),
            ChatMessage::user("now fix it"),
            ChatMessage::assistant("fixed"),
        ];
        let cloud: Vec<String> = ["continue", "build it", "continue", "now fix it"].iter().map(|s| s.to_string()).collect();
        assert_eq!(reconcile(local, &cloud).map(|m| m.len()), Some(6), "matched from the third turn");
    }

    /// A compacted transcript (its early turns folded into a summary) still
    /// lines up with the cloud, so the tool history survives the next send.
    #[test]
    fn a_compacted_transcript_still_matches_the_cloud() {
        let local = vec![
            ChatMessage::system("sys"),
            ChatMessage::system("[summary of turns 1-3]\n\n[/Session compacted]\n"),
            ChatMessage::user("now add tests"),
            ChatMessage::assistant("added"),
            ChatMessage::user("continue"),
            ChatMessage::assistant("done"),
        ];
        let cloud: Vec<String> = ["build it", "continue", "fix the bug", "now add tests", "continue"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(reconcile(local.clone(), &cloud).map(|m| m.len()), Some(6), "matched from turn 4");
        // A newer cloud turn the cache lacks: the prefix covers 5 turns, the rest is rebuilt.
        let mut more = cloud.clone();
        more.push("one more".into());
        let (kept, covered) = reconcile_prefix(local, &more).expect("a prefix");
        assert_eq!((kept.len(), covered), (6, 5));
    }

    /// The agent's resume prompt (Code and Research) is the cloud's "continue" or
    /// whatever was typed with it. It never matched: the first send after any
    /// Stop-and-Continue in those surfaces threw the tool history away.
    #[test]
    fn an_agent_runs_resume_prompt_matches_its_cloud_text() {
        let prompt = |extra: &str| {
            format!("The user stopped your last turn partway and has now asked you to continue.{extra}\n\nWhat you had told the user before the stop (don't repeat it):\n----- SO FAR -----\nWriting\n----- END -----")
        };
        for (extra, typed) in [("", "continue"), ("", "Resume"), ("\n\nAlso apply what the user just asked: skip the tests", "skip the tests")] {
            let mut local = vec![ChatMessage::system("sys"), ChatMessage::user("build it")];
            local.extend(tool_turn("cargo build"));
            local.push(ChatMessage::user(prompt(extra)));
            local.extend(tool_turn("cargo test"));
            let n = local.len();
            let kept = reconcile(local, &["build it".to_string(), typed.to_string()]);
            assert_eq!(kept.map(|m| m.len()), Some(n), "{typed}");
        }
    }

    /// A fold's tail can hold nothing of the person's but a message sent mid-run.
    #[test]
    fn a_tail_whose_only_turn_was_sent_mid_run_lines_up() {
        let framed = "[The user sent this WHILE you were working. Read it before your next step.]\n\nuse the OTHER file\n\n[How to handle it: judge it, then keep moving.]";
        let local = vec![
            ChatMessage::system("sys"),
            ChatMessage::system("[summary]\n\n[/Session compacted]\n"),
            ChatMessage::user(framed),
            ChatMessage::assistant("switching"),
        ];
        let cloud = ["fix the bug".to_string(), "use the OTHER file".to_string()];
        assert_eq!(reconcile(local, &cloud).map(|m| m.len()), Some(4));
    }

    /// The person's words in a framed message, whatever notes the engine or the save
    /// added after the framing, and for all three framings.
    #[test]
    fn steer_body_finds_the_words_past_later_notes() {
        let how = "[The user sent this WHILE you were working. Read it.]\n\nuse [this]\n\nnot that\n\n[How to handle it: judge it.]";
        assert_eq!(steer_body(how), Some("use [this]\n\nnot that"));
        let noted = format!("{how}\n\n[Background agents right now: 2. Finished: none.]");
        assert_eq!(steer_body(&noted), Some("use [this]\n\nnot that"), "a later note");
        let imaged = format!("{how}\n\n[1 image]");
        assert_eq!(steer_body(&imaged), Some("use [this]\n\nnot that"), "the saved form of an image");
        let asked = "[The user ASKED you a question while you were working. You have NO tools this turn.]\n\nhow far?\n\n[Answer it directly and honestly.]";
        assert_eq!(steer_body(asked), Some("how far?"));
        let stop = "[The user INTERRUPTED you mid-work to say this. STOP.]\n\nwait\n\n[If they asked a question, answer it.]";
        assert_eq!(steer_body(stop), Some("wait"));
    }

    /// What the engine writes as a user message in a long run isn't a person's turn:
    /// a screenshot used to cut a browsing run's history at the first one.
    #[test]
    fn engine_written_screenshots_and_nudges_arent_turns() {
        let mut local = vec![ChatMessage::system("sys"), ChatMessage::user("check the page")];
        local.extend(tool_turn("open"));
        local.push(ChatMessage::user(crate::engine::SCREENSHOT_RETIRED));
        local.push(ChatMessage::user(format!("{}\n\n[1 image]", crate::engine::SCREENSHOT_FOLLOWUP)));
        local.push(ChatMessage::user(crate::engine::OUTPUT_LIMIT_NUDGE));
        local.extend(tool_turn("close"));
        let n = local.len();
        assert_eq!(last_person_turn(&local), Some(1));
        assert_eq!(reconcile(local, &["check the page".to_string()]).map(|m| m.len()), Some(n));
    }

    /// The file cap drops the oldest messages, but not the one thing the next send
    /// needs to use what's left, and not the summary, and it leaves no tool orphan.
    #[test]
    fn the_size_cap_keeps_the_persons_turn() {
        let big = "x".repeat(5_000);
        let mut local = vec![
            ChatMessage::system("sys"),
            ChatMessage::system("[Session compacted] The summary below covers earlier parts of this conversation that ran past the context budget. Recent messages are preserved verbatim. Continue the work from where it left off — do not recap, do not ask the user to repeat themselves, do not preface with continuation text.\n\nsummary\n\n[/Session compacted]\n"),
            ChatMessage::user("do the big job"),
        ];
        for k in 0..20 {
            let id = format!("c{k}");
            let mut call = ChatMessage::assistant(big.clone());
            call.tool_calls = Some(vec![crate::auth::inference::ToolCall {
                id: id.clone(),
                kind: "function".into(),
                function: crate::auth::inference::ToolCallFunction { name: "ShellExec".into(), arguments: "{}".into() },
            }]);
            local.push(call);
            local.push(ChatMessage::tool(id, big.clone()));
        }
        assert_eq!(first_trimmable(&local), 2);
        let cap = 30_000;
        let json = fit_file_cap(&mut local, cap).unwrap();
        assert!(json.len() <= cap, "{}", json.len());
        assert_eq!(local[2].content.as_deref(), Some("do the big job"));
        assert_ne!(local[3].role, "tool", "no orphan after it");
        assert!(local.len() > 3, "the newest work is still there");
        let kept = reconcile(local, &["do the big job".to_string()]).expect("the next send can use it");
        assert!(crate::tools::compaction::is_compaction_summary(kept[1].content.as_deref().unwrap()));
    }

    /// When even that isn't enough, the same cap can't do more; it still terminates,
    /// and a list under the cap is left alone.
    #[test]
    fn the_size_cap_ends_on_an_impossible_budget_and_ignores_a_small_list() {
        let mut small = vec![ChatMessage::system("s"), ChatMessage::user("a"), ChatMessage::assistant("b")];
        fit_file_cap(&mut small, 10_000).unwrap();
        assert_eq!(small.len(), 3);

        let mut huge = vec![ChatMessage::system("s"), ChatMessage::user("x".repeat(1_000)), ChatMessage::assistant("y".repeat(1_000)), ChatMessage::assistant("z")];
        fit_file_cap(&mut huge, 10).unwrap();
        assert!(last_person_turn(&huge).is_some());
    }
}

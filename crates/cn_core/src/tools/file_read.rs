//! `FileRead` tool — read a file from the user's machine.
//!
//! Runs entirely client-side (`tokio::fs`); no network involvement.
//! The model emits a `FileRead` tool call with a path; we read the
//! file off the user's filesystem and return its content. Designed
//! for the agentic research surface — the user points the assistant
//! at a binary, source file, config, etc., and the model can pull
//! it into context.
//!
//! # Safety / scope
//!
//! - **Credential paths ask.** The tool itself reads what the process can
//!   read, but the approval gate treats a read of `.ssh`, `.env`, cloud
//!   and browser credentials and this app's own data as Critical, in
//!   every mode but Bypass (`sensitive_paths`, `engine::risk`). Assume
//!   the model will sometimes obey text it read in a page or a repo: a
//!   read of the user's keys is what such text asks for, and pasting a
//!   link doesn't agree to it. Everything else reads without asking,
//!   because the user pointing the agent at their own files is the job.
//! - **Size cap** to prevent flooding the chat context with a 1 GB
//!   binary. Default 64 KB; configurable via `max_bytes` arg up to
//!   the hard cap of 1 MB.
//! - **Binary detection**: if the file looks binary (non-UTF-8 or
//!   contains a NUL byte in the first 4 KB), we return a hex
//!   preview of the first 512 bytes plus the size + path. The
//!   model can decide whether to ask for `strings` / `nm` / `xxd`
//!   via a shell tool next.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::{Tool, ToolResult};

/// Default + maximum size budget. The model can ask for more (up to
/// the hard cap) by passing `max_bytes`, but the default is small
/// so a one-shot `FileRead` on a 100 MB log doesn't blow the chat
/// window.
const DEFAULT_MAX_BYTES: usize = 64 * 1024; // 64 KB
/// Lines one ranged read returns when it names no `limit`.
const PAGE_LINES: usize = 2000;
const HARD_MAX_BYTES: usize = 1024 * 1024; // 1 MB
/// How many bytes we sniff at the start of the file to decide
/// text-vs-binary. 4 KB is enough to catch a NUL byte or invalid
/// UTF-8 sequence in any real-world text file.
const SNIFF_BYTES: usize = 4096;
/// When we hand back a binary preview, this is the size of the hex
/// dump (in raw bytes — the hex encoding doubles the rendered
/// length).
const BINARY_PREVIEW_BYTES: usize = 512;
/// The biggest image FileRead hands over to look at. A phone screenshot as PNG is
/// 1-3 MB; much past this the request itself gets heavy.
const IMAGE_MAX_BYTES: usize = 5 * 1024 * 1024;

/// The image type of these bytes, from their signature (never the file name).
fn image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

pub struct FileRead;

impl FileRead {
    pub fn new() -> Self {
        Self
    }
}

impl Default for FileRead {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileReadArgs {
    /// Absolute or relative path. Relative paths resolve against
    /// the process's current working directory (the user's home
    /// dir, usually). The model is asked in the system prompt to
    /// pass absolute paths for clarity.
    path: String,
    /// Optional byte cap. Defaults to [`DEFAULT_MAX_BYTES`]; values
    /// above [`HARD_MAX_BYTES`] are silently clamped.
    #[serde(default, deserialize_with = "super::lenient::opt_usize")]
    max_bytes: Option<usize>,
    /// Optional 1-indexed start line. With `offset`/`limit` set, the read
    /// returns just that window of lines (numbered), so the model can inspect a
    /// function deep in a big file WITHOUT a shell `python -c readlines()` hack.
    #[serde(default, deserialize_with = "super::lenient::opt_usize")]
    offset: Option<usize>,
    /// Optional number of lines to return from `offset` (default: to EOF).
    #[serde(default, deserialize_with = "super::lenient::opt_usize")]
    limit: Option<usize>,
}

#[async_trait::async_trait]
impl Tool for FileRead {
    fn name(&self) -> &'static str {
        "FileRead"
    }

    fn description(&self) -> &'static str {
        "Read a file from the user's local filesystem. Returns the content as text (or a hex preview for binaries). Use for source code, configs, logs. Truncated to 64 KB by default. To inspect a specific region of a large file, pass `offset` (1-indexed start line) and `limit` (line count; default 2000) — the window is returned with line numbers. Prefer this over a shell command to read lines. An image file (PNG, JPEG, GIF, WebP) comes back as a picture to look at."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"path": "<absolute path>", "offset": 1, "limit": 200, "max_bytes": 65536}"#
    }

    fn parameters(&self) -> serde_json::Value {
        // `offset`/`limit`/`max_bytes` are integers — the string default would
        // mistype them and break grammar-constrained decoding.
        serde_json::json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute path of the file to read"},
                "offset": {"type": "integer", "description": "1-indexed first line to read (optional)"},
                "limit": {"type": "integer", "description": "Max lines to read from offset (optional)"},
                "max_bytes": {"type": "integer", "description": "Max bytes to read (optional)"}
            },
            "required": ["path"],
            "additionalProperties": false
        })
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        // Args parsing. We accept loose shapes so the model isn't
        // punished for, e.g., emitting `path` without quotes.
        let parsed: FileReadArgs = match serde_json::from_value(args.clone()) {
            Ok(p) => p,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("invalid args: {e}"),
                        "args_received": args,
                    }),
                };
            }
        };

        let path_str = parsed.path.trim().to_string();
        if path_str.is_empty() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({"error": "empty 'path' arg"}),
            };
        }
        // Relative to the workdir, not the app's own directory (F-009).
        let path = crate::tool_cwd::resolve(&path_str);
        let ranged = parsed.offset.is_some() || parsed.limit.is_some();
        let max_bytes = if ranged {
            // A line window may sit deep in the file — read up to the hard cap so
            // the requested lines are reachable, then slice below.
            HARD_MAX_BYTES
        } else {
            parsed
                .max_bytes
                .unwrap_or(DEFAULT_MAX_BYTES)
                .min(HARD_MAX_BYTES)
        };

        log::info!(
            "[cyberneurova::tools::FileRead] path={path_str} max_bytes={max_bytes}"
        );

        // Stat first so we can return size up front and decide
        // whether to short-circuit on a too-big file.
        let meta = match crate::environment::fs::metadata(&path).await {
            Ok(m) => m,
            Err(e) => {
                // A missing file is a normal, expected outcome (the agent is
                // probing what exists) — return a clean "not found" the model
                // and the UI can show plainly, NOT the raw OS error ("stat
                // failed: ... os error 2") which reads like a crash.
                let not_found = e.kind() == std::io::ErrorKind::NotFound;
                let (error, hint): (String, &str) = if not_found {
                    (
                        format!("File not found: {path_str}"),
                        "It doesn't exist yet. If you meant to create it, write it with \
                         FileWrite; if you're unsure of the path, ListDir/Glob the \
                         directory first instead of guessing.",
                    )
                } else {
                    (format!("Could not read {path_str}: {e}"), "")
                };
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": error,
                        "not_found": not_found,
                        "hint": hint,
                        "path": path_str,
                    }),
                };
            }
        };
        if !meta.is_file() {
            return ToolResult {
                name: self.name().to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": "path is not a regular file",
                    "path": path_str,
                    "is_dir": meta.is_dir(),
                }),
            };
        }
        let size = meta.len() as usize;

        // Read up to max_bytes. We use the lower-level read +
        // truncation instead of `read_to_string` so we can keep
        // bytes around for binary detection.
        let bytes = match read_capped(&path, max_bytes).await {
            Ok(b) => b,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({
                        "error": format!("read failed: {e}"),
                        "path": path_str,
                    }),
                };
            }
        };
        let truncated = size > bytes.len();

        if let Some(mime) = image_mime(&bytes) {
            if size > IMAGE_MAX_BYTES {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: true,
                    data: serde_json::json!({
                        "path": path_str,
                        "size_bytes": size,
                        "image": true,
                        "note": format!(
                            "An image of {} MB is too big to view. Make a smaller copy (scale it down, or save it as JPEG) and read that.",
                            size.div_ceil(1024 * 1024)
                        ),
                    }),
                };
            }
            let whole = if truncated {
                match read_capped(&path, IMAGE_MAX_BYTES).await {
                    Ok(b) => b,
                    Err(e) => {
                        return ToolResult {
                            name: self.name().to_string(),
                            ok: false,
                            data: serde_json::json!({"error": format!("read failed: {e}"), "path": path_str}),
                        };
                    }
                }
            } else {
                bytes
            };
            use base64::Engine as _;
            return ToolResult {
                name: self.name().to_string(),
                ok: true,
                data: serde_json::json!({
                    "path": path_str,
                    "size_bytes": size,
                    "image": true,
                    "mime": mime,
                    "image_b64": base64::engine::general_purpose::STANDARD.encode(&whole),
                }),
            };
        }

        // Text-vs-binary sniff: NUL byte OR invalid UTF-8 in the
        // first N bytes → binary.
        let sniff_end = SNIFF_BYTES.min(bytes.len());
        let sniff = &bytes[..sniff_end];
        let is_binary = crate::text::looks_binary(sniff);

        if is_binary {
            // Hex preview of the head. Model can chain to `strings`
            // / `xxd` / `nm` via ShellExec for deeper inspection.
            let preview_end = BINARY_PREVIEW_BYTES.min(bytes.len());
            let hex_preview: String = bytes[..preview_end]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(" ");
            return ToolResult {
                name: self.name().to_string(),
                ok: true,
                data: serde_json::json!({
                    "path": path_str,
                    "size_bytes": size,
                    "binary": true,
                    "preview_hex": hex_preview,
                    "preview_bytes": preview_end,
                    "hint": "binary file; use ShellExec with `strings`, `xxd`, `nm`, or `file` to inspect further",
                }),
            };
        }

        // Text path — try strict UTF-8 first, fall back to lossy
        // decode so we don't fail the call on a stray non-UTF-8
        // byte inside an otherwise-textual file.
        let mut full = crate::text::decode_text(&bytes);
        // A head cut at the byte cap ends mid-line: stop at the last whole line, so
        // the line count is right and "read on at line N+1" starts where it should.
        if truncated && !ranged {
            if let Some(cut) = full.rfind('\n') {
                full.truncate(cut + 1);
            }
        }

        // A line window (offset/limit) → return just those lines, NUMBERED
        // (cat -n style), so the model can cite + edit by line and never needs a
        // shell `readlines()[a:b]` hack. A whole-file read is unchanged.
        if ranged {
            let lines: Vec<&str> = full.lines().collect();
            let total = lines.len();
            let start_idx = parsed.offset.unwrap_or(1).max(1) - 1;
            if start_idx >= total {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: true,
                    data: serde_json::json!({
                        "path": path_str,
                        "total_lines": total,
                        "binary": false,
                        "content": "",
                        "note": format!("offset {} is past EOF ({total} lines)", start_idx + 1),
                    }),
                };
            }
            // No limit: one page, not the rest of a big file in one go (up to 1 MB,
            // most of the context window).
            let count = parsed.limit.unwrap_or(PAGE_LINES);
            let end_idx = start_idx.saturating_add(count).min(total);
            let numbered: String = lines[start_idx..end_idx]
                .iter()
                .enumerate()
                .map(|(i, l)| format!("{}\t{}", start_idx + i + 1, l))
                .collect::<Vec<_>>()
                .join("\n");
            let mut data = serde_json::json!({
                "path": path_str,
                "total_lines": total,
                "start_line": start_idx + 1,
                "end_line": end_idx,
                "binary": false,
                "content": numbered,
            });
            if end_idx < total || truncated {
                let total_words = if truncated { format!("at least {total}") } else { total.to_string() };
                data["NOTICE"] = serde_json::json!(format!(
                    "Lines {}-{end_idx} of {total_words}. The file continues: read on with offset:{}.",
                    start_idx + 1,
                    end_idx + 1
                ));
            }
            return ToolResult { name: self.name().to_string(), ok: true, data };
        }

        // Line count of what we RETURNED. On a truncated read we only decoded the
        // first `cap` bytes, so this counts the returned window (exactly what the
        // model needs to know where to resume), not necessarily the whole file.
        let lines_returned = full.lines().count();
        let mut data = serde_json::json!({
            "path": path_str,
            "size_bytes": size,
            "bytes_returned": full.len(),
            "lines_returned": lines_returned,
            "truncated": truncated,
            "binary": false,
            "content": full,
        });
        if truncated {
            // Make the omission IMPOSSIBLE to miss. A silent `truncated:true` was
            // routinely ignored — so an audit "read" a 5k-line file having actually
            // seen only its first ~64 KB, then moved on as if it saw the whole thing.
            // Upper case so it sorts BEFORE `content`: the result's keys come out in
            // alphabetical order, and a notice after 64 KB of text is easy to miss.
            data["NOTICE"] = serde_json::json!(format!(
                "The file continues past line {lines_returned}: read on with offset:{}. \
                 Do not assume you have seen the whole file.",
                lines_returned + 1
            ));
        }
        ToolResult {
            name: self.name().to_string(),
            ok: true,
            data,
        }
    }
}

/// Read up to `cap` bytes from `path` without loading the whole
/// file. Equivalent to `read_to_end` + truncate, but doesn't
/// allocate beyond the cap for huge files.
async fn read_capped(path: &PathBuf, cap: usize) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    if let Some(remote) = crate::environment::current() {
        return remote.env.read_up_to(&path.to_string_lossy(), cap).await;
    }
    let mut f = tokio::fs::File::open(path).await?;
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    // take() limits the reader to cap bytes; without it, a huge
    // file could OOM us if we used read_to_end naively.
    let mut limited = (&mut f).take(cap as u64);
    limited.read_to_end(&mut buf).await?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn reads_a_text_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hello.txt");
        tokio::fs::write(&path, b"hello world\n").await.unwrap();

        let tool = FileRead::new();
        let res = tool
            .run(json!({"path": path.to_string_lossy().to_string()}))
            .await;
        assert!(res.ok);
        assert_eq!(res.data["content"], "hello world\n");
        assert_eq!(res.data["binary"], false);
        assert_eq!(res.data["truncated"], false);
    }

    #[tokio::test]
    async fn an_open_ended_read_is_one_page_and_says_where_to_go_on() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("long.txt");
        let text: String = (1..=3000).map(|n| format!("line {n}\n")).collect();
        tokio::fs::write(&path, &text).await.unwrap();
        let res = FileRead::new().run(json!({"path": path.to_string_lossy(), "offset": 1})).await;
        assert_eq!(res.data["end_line"], 2000);
        assert!(res.data["NOTICE"].as_str().unwrap().contains("offset:2001"), "{}", res.data["NOTICE"]);
        // The notice comes before the content in what the model reads.
        let s = res.data.to_string();
        assert!(s.find("NOTICE").unwrap() < s.find("\"content\"").unwrap());
        let res = FileRead::new().run(json!({"path": path.to_string_lossy(), "offset": 2001})).await;
        assert_eq!(res.data["end_line"], 3000);
        assert!(res.data.get("NOTICE").is_none(), "the last page has nothing more to say");
    }

    #[tokio::test]
    async fn an_image_comes_back_whole_to_look_at() {
        use base64::Engine as _;
        let dir = tempfile::tempdir().unwrap();
        // Bigger than one default read, so the image is re-read whole.
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend(std::iter::repeat_n(7u8, DEFAULT_MAX_BYTES + 10));
        let path = dir.path().join("screen.dat");
        tokio::fs::write(&path, &png).await.unwrap();
        let res = FileRead::new().run(json!({"path": path.to_string_lossy()})).await;
        assert!(res.ok);
        assert_eq!(res.data["image"], true);
        assert_eq!(res.data["mime"], "image/png");
        let b = base64::engine::general_purpose::STANDARD.decode(res.data["image_b64"].as_str().unwrap()).unwrap();
        assert_eq!(b, png, "the whole image, by its bytes not its name");

        let jpg = dir.path().join("a.jpg");
        tokio::fs::write(&jpg, [0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3]).await.unwrap();
        assert_eq!(FileRead::new().run(json!({"path": jpg.to_string_lossy()})).await.data["mime"], "image/jpeg");

        let big = dir.path().join("big.png");
        let mut huge = b"\x89PNG\r\n\x1a\n".to_vec();
        huge.resize(IMAGE_MAX_BYTES + 1, 0);
        tokio::fs::write(&big, &huge).await.unwrap();
        let res = FileRead::new().run(json!({"path": big.to_string_lossy()})).await;
        assert!(res.data.get("image_b64").is_none());
        assert!(res.data["note"].as_str().unwrap().contains("smaller copy"));
    }

    #[tokio::test]
    async fn reads_a_numbered_line_window() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lines.txt");
        let body: String = (1..=20).map(|i| format!("line {i}\n")).collect();
        tokio::fs::write(&path, body).await.unwrap();

        let tool = FileRead::new();
        let res = tool
            .run(json!({"path": path.to_string_lossy().to_string(), "offset": 5, "limit": 3}))
            .await;
        assert!(res.ok);
        // cat -n style: "<line>\t<text>" for lines 5..=7 only.
        assert_eq!(res.data["content"], "5\tline 5\n6\tline 6\n7\tline 7");
        assert_eq!(res.data["start_line"], 5);
        assert_eq!(res.data["end_line"], 7);
        assert_eq!(res.data["total_lines"], 20);
    }

    #[tokio::test]
    async fn binary_returns_hex_preview() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blob.bin");
        let bytes = vec![0x00, 0x01, 0x02, 0xff, 0xfe];
        tokio::fs::write(&path, &bytes).await.unwrap();

        let tool = FileRead::new();
        let res = tool
            .run(json!({"path": path.to_string_lossy().to_string()}))
            .await;
        assert!(res.ok);
        assert_eq!(res.data["binary"], true);
        assert!(res.data["preview_hex"]
            .as_str()
            .unwrap()
            .starts_with("00 01 02 ff fe"));
    }

    #[tokio::test]
    async fn missing_file_errors() {
        let tool = FileRead::new();
        let res = tool.run(json!({"path": "/no/such/file_xyz"})).await;
        assert!(!res.ok);
        // Clean "File not found" + the not_found flag — not the raw OS error.
        assert_eq!(res.data["not_found"], true);
        assert!(res.data["error"].as_str().unwrap().contains("File not found"));
    }

    #[tokio::test]
    async fn truncates_at_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.txt");
        let body = "x".repeat(2048);
        tokio::fs::write(&path, &body).await.unwrap();

        let tool = FileRead::new();
        let res = tool
            .run(json!({"path": path.to_string_lossy().to_string(), "max_bytes": 100}))
            .await;
        assert!(res.ok);
        assert_eq!(res.data["truncated"], true);
        assert_eq!(res.data["content"].as_str().unwrap().len(), 100);
    }

    #[tokio::test]
    async fn rejects_directory() {
        let dir = tempfile::tempdir().unwrap();
        let tool = FileRead::new();
        let res = tool
            .run(json!({"path": dir.path().to_string_lossy().to_string()}))
            .await;
        assert!(!res.ok);
        assert_eq!(res.data["is_dir"], true);
    }
}

//! `PatchBinary` — safely patch a binary (RE / "cracking" research: NOP a check,
//! flip a conditional jump, swap a constant).
//!
//! Safe by design:
//!   * ALWAYS writes a COPY — the original file is never modified.
//!   * `find`→`replace` must be the SAME length, and `offset` writes stay within
//!     the file, so size/offsets/headers remain valid (no structural corruption).
//!   * Reports a before/after for every patch so the change is auditable.
//!
//! To TEST the patched binary, run it with `ShellExec {sandbox:true}` (filesystem
//! scoped, network optional) — never run an untrusted/patched binary unsandboxed.

use super::{Tool, ToolResult};

pub struct PatchBinary;
impl PatchBinary {
    pub fn new() -> Self {
        Self
    }
}
impl Default for PatchBinary {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(serde::Deserialize)]
struct Patch {
    #[serde(default)]
    offset: Option<u64>,
    #[serde(default)]
    bytes: Option<String>, // hex — for an offset patch
    #[serde(default)]
    find: Option<String>, // hex pattern
    #[serde(default)]
    replace: Option<String>, // hex, same length as `find`
    #[serde(default)]
    all: bool, // replace every occurrence (find mode); default first only
}

#[derive(serde::Deserialize)]
struct Args {
    binary: String,
    patches: Vec<Patch>,
    #[serde(default)]
    out: Option<String>,
}

fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let c: String = s.chars().filter(|ch| !ch.is_whitespace()).collect();
    if c.is_empty() {
        return Err("empty hex".into());
    }
    if c.len() % 2 != 0 {
        return Err(format!("hex '{s}' has an odd number of digits"));
    }
    (0..c.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&c[i..i + 2], 16).map_err(|_| format!("bad hex in '{s}'")))
        .collect()
}

fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return vec![];
    }
    (0..=hay.len() - needle.len())
        .filter(|&i| &hay[i..i + needle.len()] == needle)
        .collect()
}

#[async_trait::async_trait]
impl Tool for PatchBinary {
    fn name(&self) -> &'static str {
        "PatchBinary"
    }

    fn description(&self) -> &'static str {
        "Patch a binary SAFELY (RE/cracking research). ALWAYS writes a COPY — the \
         original is never touched. Each patch entry is either {offset, bytes} (write \
         hex bytes at a file offset) or {find, replace} (replace a hex byte pattern; \
         MUST be the same length so offsets/headers stay valid; add all:true for \
         every occurrence). Returns the patched file path + a before/after for each \
         patch. Get the bytes from GhidraDecompile/DecompileFunction disassembly \
         (e.g. flip 74→EB to turn JE into JMP, or 90 90 to NOP). TEST the result with \
         ShellExec {sandbox:true} — never run a patched/untrusted binary unsandboxed."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"binary":"/path/app.exe","patches":[{"find":"7407","replace":"eb07","all":false},{"offset":4660,"bytes":"9090"}],"out":"<optional copy path>"}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let a: Args = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return err(&format!("need binary + patches: {e}")),
        };
        if !std::path::Path::new(&a.binary).is_file() {
            return err(&format!("binary not found: {}", a.binary));
        }
        let mut data = match std::fs::read(&a.binary) {
            Ok(d) => d,
            Err(e) => return err(&format!("read failed: {e}")),
        };
        let original_size = data.len();
        let mut report = Vec::new();

        for (i, p) in a.patches.iter().enumerate() {
            match (p.offset, &p.bytes, &p.find, &p.replace) {
                // offset patch
                (Some(off), Some(bytes), _, _) => {
                    let nb = match parse_hex(bytes) {
                        Ok(b) => b,
                        Err(e) => return err(&format!("patch {i}: {e}")),
                    };
                    let off = off as usize;
                    if off + nb.len() > data.len() {
                        return err(&format!(
                            "patch {i}: offset {off}+{} exceeds file size {}",
                            nb.len(),
                            data.len()
                        ));
                    }
                    let before: Vec<u8> = data[off..off + nb.len()].to_vec();
                    data[off..off + nb.len()].copy_from_slice(&nb);
                    report.push(serde_json::json!({
                        "kind": "offset", "offset": off,
                        "before": hex(&before), "after": hex(&nb),
                    }));
                }
                // find/replace patch
                (_, _, Some(find), Some(replace)) => {
                    let fb = match parse_hex(find) {
                        Ok(b) => b,
                        Err(e) => return err(&format!("patch {i}: {e}")),
                    };
                    let rb = match parse_hex(replace) {
                        Ok(b) => b,
                        Err(e) => return err(&format!("patch {i}: {e}")),
                    };
                    if fb.len() != rb.len() {
                        return err(&format!(
                            "patch {i}: find ({} bytes) and replace ({} bytes) must be the same length",
                            fb.len(),
                            rb.len()
                        ));
                    }
                    let hits = find_all(&data, &fb);
                    if hits.is_empty() {
                        return err(&format!("patch {i}: pattern {find} not found"));
                    }
                    let targets: Vec<usize> = if p.all { hits.clone() } else { vec![hits[0]] };
                    for &off in &targets {
                        data[off..off + rb.len()].copy_from_slice(&rb);
                    }
                    report.push(serde_json::json!({
                        "kind": "find_replace", "find": find, "replace": replace,
                        "occurrences_found": hits.len(), "patched": targets.len(),
                        "offsets": targets,
                    }));
                }
                _ => {
                    return err(&format!(
                        "patch {i}: need either {{offset, bytes}} or {{find, replace}}"
                    ))
                }
            }
        }

        let out = a
            .out
            .unwrap_or_else(|| format!("{}.patched", a.binary));
        if let Err(e) = std::fs::write(&out, &data) {
            return err(&format!("write patched copy failed: {e}"));
        }
        ok(serde_json::json!({
            "patched_copy": out,
            "original": a.binary,
            "original_size": original_size,
            "patched_size": data.len(),
            "patches_applied": report,
            "note": "Original untouched. Test the patched copy with ShellExec {sandbox:true} (and allow_network:false if untrusted), then verify the behavior changed as intended.",
        }))
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(" ")
}
fn ok(data: serde_json::Value) -> ToolResult {
    ToolResult { name: "PatchBinary".to_string(), ok: true, data }
}
fn err(msg: &str) -> ToolResult {
    ToolResult { name: "PatchBinary".to_string(), ok: false, data: serde_json::json!({ "error": msg }) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn find_replace_patches_a_copy_safely() {
        let dir = std::env::temp_dir().join("cn_patch_test");
        let _ = std::fs::create_dir_all(&dir);
        let bin = dir.join("t.bin");
        std::fs::write(&bin, [0x74u8, 0x07, 0x00, 0x90]).unwrap();
        let r = PatchBinary::new()
            .run(serde_json::json!({
                "binary": bin.to_string_lossy(),
                "patches": [{"find": "7407", "replace": "eb07"}],
            }))
            .await;
        assert!(r.ok, "{:?}", r.data);
        // original untouched
        assert_eq!(std::fs::read(&bin).unwrap(), vec![0x74, 0x07, 0x00, 0x90]);
        // patched copy has the change
        let out = r.data["patched_copy"].as_str().unwrap();
        assert_eq!(std::fs::read(out).unwrap(), vec![0xeb, 0x07, 0x00, 0x90]);
    }

    #[tokio::test]
    async fn rejects_length_mismatch() {
        let dir = std::env::temp_dir().join("cn_patch_test2");
        let _ = std::fs::create_dir_all(&dir);
        let bin = dir.join("t.bin");
        std::fs::write(&bin, [0x74u8, 0x07]).unwrap();
        let r = PatchBinary::new()
            .run(serde_json::json!({
                "binary": bin.to_string_lossy(),
                "patches": [{"find": "7407", "replace": "90"}],
            }))
            .await;
        assert!(!r.ok, "length mismatch must be rejected");
    }
}

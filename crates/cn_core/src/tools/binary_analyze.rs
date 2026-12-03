//! Binary triage tools (binary-analysis Phase 1) — zero external deps.
//!
//! `BinaryInfo` parses an executable/library header (ELF / PE / Mach-O /
//! archive, plus magic detection for DEX / ZIP-APK) with the pure-Rust
//! `goblin` crate and reports format, arch, bitness, endianness, entry,
//! linked libraries, symbol counts, sha256. `BinaryStrings` extracts
//! printable strings. Both are read-only and safe on untrusted samples.
//!
//! Deeper analysis (decompile, call graph) is Phase 2+ (Ghidra/rizin) —
//!.

use std::path::Path;

use serde::Deserialize;

use super::{Tool, ToolResult};
pub use crate::tools::BinaryReport;

/// Cap the full read so a giant blob can't OOM the app. 64 MB covers
/// typical native libs / APK members; bigger targets need the streaming
/// Phase 2 path.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Default cap on strings returned per call (keeps tool output well under
/// the context budget — see the design doc's context strategy).
const DEFAULT_STRING_LIMIT: usize = 400;


fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn elf_machine_name(m: u16) -> &'static str {
    match m {
        3 => "x86 (i386)",
        62 => "x86-64",
        40 => "ARM",
        183 => "AArch64 (ARM64)",
        243 => "RISC-V",
        8 => "MIPS",
        21 => "PowerPC64",
        _ => "unknown",
    }
}

fn pe_machine_name(m: u16) -> &'static str {
    match m {
        0x014c => "x86 (i386)",
        0x8664 => "x86-64",
        0x01c0 | 0x01c4 => "ARM",
        0xaa64 => "AArch64 (ARM64)",
        _ => "unknown",
    }
}

fn mach_cpu_name(c: u32) -> &'static str {
    // cpu_type_t (low 24 bits); 0x0100_0000 = 64-bit flag.
    match c & 0x00ff_ffff {
        7 => "x86 / x86-64",
        12 => "ARM / ARM64",
        _ => "unknown",
    }
}

/// Parse `path` into a [`BinaryReport`]. Returns a friendly error string on
/// unreadable / oversized files. Magic-detects DEX + ZIP (APK/JAR) which
/// goblin doesn't cover; everything else goes through goblin.
pub fn analyze_binary(path: &Path) -> Result<BinaryReport, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("stat failed: {e}"))?;
    let size = meta.len();
    if size > MAX_FILE_BYTES {
        return Err(format!(
            "file is {size} bytes (cap {MAX_FILE_BYTES}); too large for Phase-1 triage"
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("read failed: {e}"))?;
    analyze_bytes(&bytes, path.to_string_lossy().to_string(), size)
}

/// Parse already-read bytes into a [`BinaryReport`]. Split out from
/// [`analyze_binary`] so it's unit-testable without a real file on disk.
pub fn analyze_bytes(bytes: &[u8], disp: String, size: u64) -> Result<BinaryReport, String> {
    let sha256 = sha256_hex(bytes);

    let base = |format: &str, arch: &str, bits: u8, endian: &str| BinaryReport {
        path: disp.clone(),
        size,
        sha256: sha256.clone(),
        format: format.to_string(),
        arch: arch.to_string(),
        bits,
        endianness: endian.to_string(),
        entry: 0,
        stripped: false,
        libraries: Vec::new(),
        import_count: 0,
        export_count: 0,
        section_count: 0,
    };

    if bytes.starts_with(b"dex\n") {
        return Ok(base("DEX (Android Dalvik bytecode)", "dalvik", 0, "little"));
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return Ok(base(
            "ZIP container (APK / JAR) — use ApkAnalyze for manifest/perms",
            "n/a",
            0,
            "little",
        ));
    }

    use goblin::Object;
    let obj = Object::parse(&bytes).map_err(|e| format!("parse failed: {e}"))?;
    let report = match obj {
        Object::Elf(elf) => {
            let bits = if elf.is_64 { 64 } else { 32 };
            let endian = if elf.little_endian { "little" } else { "big" };
            let imports = elf.dynsyms.iter().filter(|s| s.is_import()).count();
            let exports = elf
                .dynsyms
                .iter()
                .filter(|s| !s.is_import() && s.st_value != 0)
                .count();
            BinaryReport {
                format: "ELF".into(),
                arch: elf_machine_name(elf.header.e_machine).into(),
                bits,
                endianness: endian.into(),
                entry: elf.entry,
                stripped: elf.syms.is_empty(),
                libraries: elf.libraries.iter().map(|s| s.to_string()).collect(),
                import_count: imports,
                export_count: exports,
                section_count: elf.section_headers.len(),
                ..base("ELF", "", bits, endian)
            }
        }
        Object::PE(pe) => {
            let bits = if pe.is_64 { 64 } else { 32 };
            BinaryReport {
                format: "PE (Windows)".into(),
                arch: pe_machine_name(pe.header.coff_header.machine).into(),
                bits,
                endianness: "little".into(),
                entry: pe.entry as u64,
                stripped: false,
                libraries: pe.libraries.iter().map(|s| s.to_string()).collect(),
                import_count: pe.imports.len(),
                export_count: pe.exports.len(),
                section_count: pe.sections.len(),
                ..base("PE", "", bits, "little")
            }
        }
        Object::Mach(goblin::mach::Mach::Binary(macho)) => {
            let bits = if macho.is_64 { 64 } else { 32 };
            BinaryReport {
                format: "Mach-O".into(),
                arch: mach_cpu_name(macho.header.cputype).into(),
                bits,
                endianness: if macho.little_endian { "little" } else { "big" }.into(),
                entry: macho.entry,
                stripped: false,
                libraries: macho.libs.iter().map(|s| s.to_string()).collect(),
                import_count: macho.imports().map(|i| i.len()).unwrap_or(0),
                export_count: macho.exports().map(|e| e.len()).unwrap_or(0),
                section_count: macho.segments.len(),
                ..base("Mach-O", "", bits, "little")
            }
        }
        Object::Mach(goblin::mach::Mach::Fat(_)) => {
            base("Mach-O universal (fat) — multiple arches", "multi", 0, "little")
        }
        Object::Archive(ar) => BinaryReport {
            section_count: ar.members().len(),
            ..base("Static archive (.a)", "n/a", 0, "n/a")
        },
        Object::Unknown(magic) => {
            base(&format!("unknown (magic {magic:#x})"), "unknown", 0, "n/a")
        }
        _ => base("unrecognized object", "unknown", 0, "n/a"),
    };
    Ok(report)
}

/// Extract printable ASCII runs of at least `min_len` chars. Returns
/// `(offset, text)` pairs, capped at `limit`. Optional case-insensitive
/// `filter` substring.
pub fn extract_ascii_strings(
    bytes: &[u8],
    min_len: usize,
    limit: usize,
    filter: Option<&str>,
) -> Vec<(usize, String)> {
    let min_len = min_len.max(1);
    let filter_lc = filter.map(|f| f.to_lowercase());
    let mut out = Vec::new();
    let mut run_start = 0usize;
    let mut run = String::new();
    let flush = |start: usize, run: &mut String, out: &mut Vec<(usize, String)>| {
        if run.chars().count() >= min_len {
            let keep = match &filter_lc {
                Some(f) => run.to_lowercase().contains(f),
                None => true,
            };
            if keep {
                out.push((start, std::mem::take(run)));
            }
        }
        run.clear();
    };
    for (i, &b) in bytes.iter().enumerate() {
        if (0x20..=0x7e).contains(&b) {
            if run.is_empty() {
                run_start = i;
            }
            run.push(b as char);
            if out.len() >= limit {
                break;
            }
        } else {
            flush(run_start, &mut run, &mut out);
            if out.len() >= limit {
                break;
            }
        }
    }
    flush(run_start, &mut run, &mut out);
    out.truncate(limit);
    out
}

// ---- Tools ----------------------------------------------------------------

pub struct BinaryInfo;
impl BinaryInfo {
    pub fn new() -> Self {
        Self
    }
}
impl Default for BinaryInfo {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize)]
struct BinaryInfoArgs {
    path: String,
}

#[async_trait::async_trait]
impl Tool for BinaryInfo {
    fn name(&self) -> &'static str {
        "BinaryInfo"
    }
    fn description(&self) -> &'static str {
        "Triage an executable / shared library (ELF, PE, Mach-O, static archive; \
         magic-detects DEX and ZIP/APK). Reports format, arch, bitness, endianness, \
         entry point, linked libraries, import/export + section counts, stripped \
         status, and sha256. Read-only and safe on untrusted samples. Use this \
         FIRST when handed a binary; for APK manifest/perms use ApkAnalyze."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"path": "/abs/path/to/binary"}"#
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: BinaryInfoArgs = match serde_json::from_value(args.clone()) {
            Ok(p) => p,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({ "error": format!("invalid args: {e}"), "args_received": args }),
                }
            }
        };
        let path = std::path::PathBuf::from(&parsed.path);
        let name = self.name().to_string();
        let result = tokio::task::spawn_blocking(move || analyze_binary(&path)).await;
        match result {
            Ok(Ok(report)) => {
                // Surface in the dock Binary panel (process-global store).
                crate::binary_store::BinaryAnalysisStore::get()
                    .push(report.clone());
                let summary = format!(
                    "{} {}-bit {} \u{2022} {} libs \u{2022} {} imports \u{2022} {} sections{}",
                    report.format,
                    report.bits,
                    report.arch,
                    report.libraries.len(),
                    report.import_count,
                    report.section_count,
                    if report.stripped { " \u{2022} stripped" } else { "" },
                );
                let data = serde_json::to_value(&report).unwrap_or(serde_json::json!({}));
                let mut data = data;
                if let Some(obj) = data.as_object_mut() {
                    obj.insert("summary".into(), serde_json::json!(summary));
                }
                ToolResult { name, ok: true, data }
            }
            Ok(Err(e)) => ToolResult {
                name,
                ok: false,
                data: serde_json::json!({ "error": e, "path": parsed.path }),
            },
            Err(e) => ToolResult {
                name,
                ok: false,
                data: serde_json::json!({ "error": format!("analysis task failed: {e}"), "path": parsed.path }),
            },
        }
    }
}

pub struct BinaryStrings;
impl BinaryStrings {
    pub fn new() -> Self {
        Self
    }
}
impl Default for BinaryStrings {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Deserialize)]
struct BinaryStringsArgs {
    path: String,
    #[serde(default)]
    min_len: Option<usize>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    filter: Option<String>,
}

#[async_trait::async_trait]
impl Tool for BinaryStrings {
    fn name(&self) -> &'static str {
        "BinaryStrings"
    }
    fn description(&self) -> &'static str {
        "Extract printable ASCII strings from a file (like `strings`). Args: path, \
         optional min_len (default 4), limit (default 400), and filter (case- \
         insensitive substring). Returns (offset, text) pairs. Read-only; safe on \
         untrusted samples. Use to find URLs, keys, paths, error messages, etc."
    }
    fn args_hint(&self) -> &'static str {
        r#"{"path": "/abs/path/to/binary", "min_len": 4, "limit": 400, "filter": "http"}"#
    }
    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let parsed: BinaryStringsArgs = match serde_json::from_value(args.clone()) {
            Ok(p) => p,
            Err(e) => {
                return ToolResult {
                    name: self.name().to_string(),
                    ok: false,
                    data: serde_json::json!({ "error": format!("invalid args: {e}"), "args_received": args }),
                }
            }
        };
        let name = self.name().to_string();
        let path = std::path::PathBuf::from(&parsed.path);
        let min_len = parsed.min_len.unwrap_or(4);
        let limit = parsed.limit.unwrap_or(DEFAULT_STRING_LIMIT).min(2000);
        let filter = parsed.filter.clone();
        let job = tokio::task::spawn_blocking(move || {
            let meta = std::fs::metadata(&path).map_err(|e| format!("stat failed: {e}"))?;
            if meta.len() > MAX_FILE_BYTES {
                return Err(format!("file too large ({} bytes)", meta.len()));
            }
            let bytes = std::fs::read(&path).map_err(|e| format!("read failed: {e}"))?;
            Ok::<_, String>(extract_ascii_strings(&bytes, min_len, limit, filter.as_deref()))
        })
        .await;
        match job {
            Ok(Ok(hits)) => {
                let lines: Vec<serde_json::Value> = hits
                    .iter()
                    .map(|(off, s)| serde_json::json!({ "offset": off, "text": s }))
                    .collect();
                ToolResult {
                    name,
                    ok: true,
                    data: serde_json::json!({
                        "path": parsed.path,
                        "count": lines.len(),
                        "summary": format!("{} strings (min_len {})", lines.len(), min_len),
                        "strings": lines,
                    }),
                }
            }
            Ok(Err(e)) => ToolResult {
                name,
                ok: false,
                data: serde_json::json!({ "error": e, "path": parsed.path }),
            },
            Err(e) => ToolResult {
                name,
                ok: false,
                data: serde_json::json!({ "error": format!("strings task failed: {e}") }),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid 64-byte ELF64 little-endian x86-64 header with no program
    /// or section headers — the smallest thing goblin will parse as ELF.
    fn minimal_elf64() -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // ELFDATA2LSB (little-endian)
        b[6] = 1; // EV_CURRENT
        b[16..18].copy_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
        b[18..20].copy_from_slice(&62u16.to_le_bytes()); // e_machine = x86-64
        b[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        b[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes()); // e_entry
        // e_phoff / e_shoff stay 0 → no headers to read.
        b[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        b
    }

    #[test]
    fn parses_minimal_elf64() {
        let bytes = minimal_elf64();
        let r = analyze_bytes(&bytes, "/t/min.elf".into(), bytes.len() as u64)
            .expect("parse minimal ELF");
        assert_eq!(r.format, "ELF");
        assert_eq!(r.bits, 64);
        assert_eq!(r.endianness, "little");
        assert_eq!(r.arch, "x86-64");
        assert_eq!(r.entry, 0x40_1000);
        assert_eq!(r.sha256.len(), 64);
    }

    #[test]
    fn detects_zip_and_dex_magic() {
        let zip = analyze_bytes(b"PK\x03\x04rest of zip", "/x.apk".into(), 13).expect("zip");
        assert!(zip.format.contains("ZIP"), "got {:?}", zip.format);
        let dex = analyze_bytes(b"dex\n035\0aa", "/x.dex".into(), 9).expect("dex");
        assert!(dex.format.contains("DEX"), "got {:?}", dex.format);
    }

    #[test]
    fn extracts_ascii_strings_with_filter() {
        let blob = b"\x00\x01hello world\x00xx\x00https://example.com\x00\x02";
        let all = extract_ascii_strings(blob, 4, 100, None);
        assert!(all.iter().any(|(_, s)| s == "hello world"));
        let filtered = extract_ascii_strings(blob, 4, 100, Some("HTTP"));
        assert_eq!(filtered.len(), 1);
        assert!(filtered[0].1.contains("example.com"));
    }
}

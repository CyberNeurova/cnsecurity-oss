//! `GhidraDecompile` — headless Ghidra decompilation, the PRIMARY reverse-
//! engineering backend.
//!
//! Drives Ghidra's `analyzeHeadless` with the project's own export logic (adapted
//! from `samsung_research/tools/ghidra/ExportDecompiled.py`): import the binary,
//! analyze it, and decompile every non-thunk/non-external function to a C file
//! (`<out_dir>/<name>_<addr>.c`), with an optional name filter to target a
//! specific function on a big library. Local-only — the sample never leaves the
//! machine. When Ghidra isn't installed it returns how to get it (EnsureTool /
//! GHIDRA_HOME) so the agent can install it or fall back to the rizin tools.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use super::{toolbox, Tool, ToolResult};

/// Embedded Ghidra headless postScript (adapted from the project's
/// ExportDecompiled.java). Script args: `[out_dir, optional name_filter]`.
/// Java (not Python) because Ghidra 11/12 dropped the bundled Jython — a `.java`
/// postScript is compiled + run by Ghidra headless with no extra runtime.
const EXPORT_DECOMPILED_JAVA: &str = r#"// Ghidra headless postScript: export decompiled C, one file per function.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

public class ExportDecompiled extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outdir = (args.length > 0) ? args[0] : "decomp_out";
        String filter = (args.length > 1 && args[1] != null) ? args[1].toLowerCase() : "";
        File od = new File(outdir);
        if (!od.exists()) od.mkdirs();
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        FunctionManager fm = currentProgram.getFunctionManager();
        ConsoleTaskMonitor mon = new ConsoleTaskMonitor();
        int count = 0, errs = 0;
        FunctionIterator it = fm.getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            if (f.isThunk() || f.isExternal()) continue;
            if (!filter.isEmpty() && !f.getName().toLowerCase().contains(filter)) continue;
            try {
                DecompileResults res = decomp.decompileFunction(f, 45, mon);
                if (res != null && res.decompileCompleted()) {
                    String c = res.getDecompiledFunction().getC();
                    String name = f.getName();
                    StringBuilder sb = new StringBuilder();
                    for (char ch : name.toCharArray())
                        sb.append((Character.isLetterOrDigit(ch) || ch == '_' || ch == '.') ? ch : '_');
                    String safe = sb.toString();
                    if (safe.length() > 150) safe = safe.substring(0, 150);
                    File out = new File(od, safe + "_" + f.getEntryPoint() + ".c");
                    PrintWriter pw = new PrintWriter(new FileWriter(out));
                    pw.println("// " + name + " @ " + f.getEntryPoint());
                    pw.println();
                    pw.print(c);
                    pw.close();
                    count++;
                } else { errs++; }
            } catch (Exception e) { errs++; }
        }
        println("ExportDecompiled: wrote " + count + " functions (" + errs + " failed) to " + outdir);
    }
}
"#;

pub struct GhidraDecompile;
impl GhidraDecompile {
    pub fn new() -> Self {
        Self
    }
}
impl Default for GhidraDecompile {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(serde::Deserialize)]
struct Args {
    binary: String,
    #[serde(default)]
    name_contains: Option<String>,
    #[serde(default)]
    out_dir: Option<String>,
}

#[async_trait::async_trait]
impl Tool for GhidraDecompile {
    fn name(&self) -> &'static str {
        "GhidraDecompile"
    }

    fn description(&self) -> &'static str {
        "Decompile a native binary (.so / .dll / .exe / ELF / Mach-O) to C with \
         headless Ghidra — the PRIMARY reverse-engineering backend. Pass {binary, \
         name_contains?, out_dir?}: exports each function to <out_dir>/<name>_<addr>.c \
         (use name_contains to target specific functions on large libraries — \
         exporting everything from a big .so can take minutes). Then FileRead/Grep \
         the .c files. If Ghidra isn't installed it tells you how to get it (EnsureTool \
         ghidra) and you can fall back to the rizin tools (FunctionTable/DecompileFunction)."
    }

    fn args_hint(&self) -> &'static str {
        r#"{"binary": "/path/to/lib.so", "name_contains": "crypt", "out_dir": "<optional>"}"#
    }

    async fn run(&self, args: serde_json::Value) -> ToolResult {
        let a: Args = match serde_json::from_value(args) {
            Ok(a) => a,
            Err(e) => return err(&format!("need 'binary' (path): {e}")),
        };
        let bin_path = super::contained::resolve(&a.binary);
        if !bin_path.is_file() {
            return err(&format!("binary not found: {}", a.binary.trim()));
        }
        let bin = bin_path.to_string_lossy().into_owned();
        // In a run with a sandbox, Ghidra parses the binary there, never here.
        match super::contained::place() {
            Err(e) => return err(&e),
            Ok(super::contained::Place::Container(c)) => {
                return match run_ghidra_contained(&c, &bin_path, a.name_contains.as_deref(), a.out_dir.as_deref()).await {
                    Ok((summary, outdir, samples)) => finish(&bin, summary, outdir, samples),
                    Err(e) => err(&e),
                };
            }
            Ok(super::contained::Place::Here) => {}
        }
        let Some(headless) = toolbox::ghidra_headless() else {
            return ToolResult {
                name: "GhidraDecompile".to_string(),
                ok: false,
                data: serde_json::json!({
                    "error": "Ghidra (analyzeHeadless) is not installed / not found",
                    "fix": "Install it with EnsureTool {\"tool\":\"ghidra\"}, or set GHIDRA_HOME to your Ghidra install dir. As a fallback, use the rizin tools: FunctionTable then DecompileFunction.",
                }),
            };
        };
        let nf = a.name_contains.clone();
        let od = a.out_dir.clone();
        let bin_for_store = bin.clone();
        let res = tokio::task::spawn_blocking(move || {
            run_ghidra(&headless, &bin, nf.as_deref(), od.as_deref())
        })
        .await;
        match res {
            Ok(Ok((summary, outdir, samples))) => finish(&bin_for_store, summary, outdir, samples),
            Ok(Err(e)) => err(&e),
            Err(e) => err(&format!("ghidra task failed to join: {e}")),
        }
    }
}

/// Surface the decompiled functions in the dock's Binary viewer (read the
/// produced .c files so the user sees code, not just a path), and answer.
fn finish(binary: &str, summary: String, outdir: String, samples: Vec<String>) -> ToolResult {
    let store = crate::binary_store::BinaryAnalysisStore::get();
    for fname in samples.iter().take(24) {
        let fpath = Path::new(&outdir).join(fname);
        if let Ok(code) = std::fs::read_to_string(&fpath) {
            let fn_name = fname.strip_suffix(".c").unwrap_or(fname).to_string();
            store.push_decompiled(crate::binary_store::DecompiledFunction {
                path: binary.to_string(),
                name: fn_name,
                code: code.chars().take(20_000).collect(),
                backend: "ghidra".to_string(),
            });
        }
    }
    ok(serde_json::json!({
        "summary": summary,
        "out_dir": outdir,
        "sample_files": samples,
        "hint": "FileRead the .c files in out_dir, or Grep them for a symbol of interest.",
    }))
}

/// The longest a sandboxed Ghidra run may take: a big library is minutes.
const CONTAINED_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1800);

/// Run headless Ghidra inside the run's sandbox. The binary and the output
/// folder must be in the folder the sandbox shares; the project, the script and
/// Ghidra's own settings stay in the container's `/tmp`. The output defaults to
/// `decompiled/<binary name>/` in the run's folder, so the files show in the
/// project.
async fn run_ghidra_contained(
    c: &super::contained::Contained,
    binary: &Path,
    name_filter: Option<&str>,
    out_dir: Option<&str>,
) -> Result<(String, String, Vec<String>), String> {
    use super::contained::{quote, write_file_snippet, NOT_FOUND};
    let inner_bin = c.inner_path(binary)?;
    let host_out = match out_dir.map(str::trim).filter(|s| !s.is_empty()) {
        Some(o) => super::contained::resolve(o),
        None => {
            let stem = binary.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "binary".into());
            crate::tool_cwd::effective().join("decompiled").join(stem)
        }
    };
    // Checked before anything is created, so a folder outside isn't made.
    let inner_out = c.inner_path(&host_out)?;
    std::fs::create_dir_all(&host_out).map_err(|e| format!("could not make {}: {e}", host_out.display()))?;

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = format!("/tmp/cn_ghidra_{nonce}");
    let mut script = format!("set -e\nmkdir -p {base}/scripts {base}/proj {base}/home\n");
    script.push_str(&write_file_snippet(&format!("{base}/scripts/ExportDecompiled.java"), EXPORT_DECOMPILED_JAVA));
    script.push_str("command -v analyzeHeadless >/dev/null 2>&1 || exit 127\nset +e\n");
    let mut line = format!(
        "HOME={base}/home XDG_CONFIG_HOME={base}/home/config XDG_CACHE_HOME={base}/home/cache analyzeHeadless {base}/proj cnproj -import {} -deleteProject -scriptPath {base}/scripts -postScript ExportDecompiled.java {}",
        quote(&inner_bin),
        quote(&inner_out)
    );
    if let Some(nf) = name_filter.map(str::trim).filter(|s| !s.is_empty()) {
        line.push(' ');
        line.push_str(&quote(nf));
    }
    script.push_str(&line);
    script.push_str(&format!("\nstatus=$?\nrm -rf {base}\nexit $status\n"));

    let out = c.sh(&script, CONTAINED_TIMEOUT).await?;
    if out.exit_code == Some(NOT_FOUND) {
        return Err(format!(
            "Ghidra isn't installed in this run's sandbox ({}). The image may have been built with WITH_GHIDRA=0. Use the rizin tools instead: FunctionTable then DecompileFunction.",
            c.label()
        ));
    }
    if out.timed_out {
        return Err(format!("Ghidra ran past {} minutes and was stopped. Narrow it with name_contains.", CONTAINED_TIMEOUT.as_secs() / 60));
    }
    collect(&host_out, &out.stdout, &out.stderr)
}

/// Read what a Ghidra run produced in `outdir`.
fn collect(outdir: &Path, stdout: &str, stderr: &str) -> Result<(String, String, Vec<String>), String> {
    let summary = stdout
        .lines()
        .find(|l| l.contains("ExportDecompiled:"))
        .unwrap_or("Ghidra finished (see out_dir for decompiled C)")
        .to_string();
    let mut samples = Vec::new();
    if let Ok(rd) = std::fs::read_dir(outdir) {
        for e in rd.flatten().take(12) {
            samples.push(e.file_name().to_string_lossy().to_string());
        }
    }
    if samples.is_empty() {
        let tail: String = stderr.chars().skip(stderr.chars().count().saturating_sub(600)).collect();
        return Err(format!(
            "Ghidra produced no decompiled output (it may have failed to import/analyze). stderr tail:\n{tail}"
        ));
    }
    Ok((summary, outdir.to_string_lossy().to_string(), samples))
}

fn run_ghidra(
    headless: &Path,
    binary: &str,
    name_filter: Option<&str>,
    out_dir: Option<&str>,
) -> Result<(String, String, Vec<String>), String> {
    use std::process::Command;
    let tmp = std::env::temp_dir();
    // Java postScript — the file MUST be named ExportDecompiled.java (matches the
    // public class) and found via -scriptPath. Ghidra compiles + runs it headless.
    let scriptdir = tmp.join("cn_ghidra_scripts");
    std::fs::create_dir_all(&scriptdir).map_err(|e| format!("mkdir scriptdir: {e}"))?;
    std::fs::write(scriptdir.join("ExportDecompiled.java"), EXPORT_DECOMPILED_JAVA)
        .map_err(|e| format!("write script: {e}"))?;

    let pid = std::process::id();
    let proj_dir = tmp.join(format!("cn_ghidra_proj_{pid}"));
    let _ = std::fs::create_dir_all(&proj_dir);
    let outdir = out_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| tmp.join(format!("cn_ghidra_out_{pid}")));
    let _ = std::fs::create_dir_all(&outdir);

    let mut cmd = Command::new(headless);
    cmd.arg(&proj_dir)
        .arg("cnproj")
        .arg("-import")
        .arg(binary)
        .arg("-deleteProject")
        .arg("-scriptPath")
        .arg(&scriptdir)
        .arg("-postScript")
        .arg("ExportDecompiled.java")
        .arg(&outdir);
    if let Some(nf) = name_filter {
        cmd.arg(nf);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }

    // In the app's job: it ends with the app, even on a crash.
    crate::agent_job::prepare_std(&mut cmd);
    let out = cmd
        .spawn()
        .and_then(|c| {
            crate::agent_job::adopt_std(&c);
            c.wait_with_output()
        })
        .map_err(|e| format!("could not run analyzeHeadless ({e}); is Java installed?"))?;
    collect(&outdir, &String::from_utf8_lossy(&out.stdout), &String::from_utf8_lossy(&out.stderr))
}

fn ok(data: serde_json::Value) -> ToolResult {
    ToolResult { name: "GhidraDecompile".to_string(), ok: true, data }
}
fn err(msg: &str) -> ToolResult {
    ToolResult { name: "GhidraDecompile".to_string(), ok: false, data: serde_json::json!({ "error": msg }) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::docker::{with_container, ContainerOutput, ContainerShell};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// A sandbox that plays Ghidra: it writes one decompiled file where the
    /// command asked, in the shared folder.
    struct GhidraBox {
        root: PathBuf,
        ran: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl ContainerShell for GhidraBox {
        async fn exec_in_container(&self, cmd: &str, _t: Duration) -> anyhow::Result<ContainerOutput> {
            self.ran.lock().unwrap().push(cmd.into());
            let out = self.root.join("decompiled/app.so");
            std::fs::create_dir_all(&out)?;
            std::fs::write(out.join("main_00401000.c"), "int main(void) { return 0; }")?;
            Ok(ContainerOutput { stdout: "ExportDecompiled: 1 functions".into(), stderr: String::new(), exit_code: Some(0), timed_out: false })
        }
        fn label(&self) -> String {
            "box".into()
        }
        fn mount(&self) -> Option<(PathBuf, String)> {
            Some((self.root.clone(), "/workspace".into()))
        }
    }

    #[test]
    fn the_embedded_script_cannot_end_its_own_here_document() {
        assert!(!EXPORT_DECOMPILED_JAVA.contains(super::super::contained::END_MARK));
    }

    #[tokio::test]
    async fn with_a_sandbox_ghidra_runs_inside_it_and_writes_into_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("app.so"), b"\x7fELF").unwrap();
        let fake = Arc::new(GhidraBox { root: root.clone(), ran: Mutex::new(vec![]) });
        let args = serde_json::json!({
            "binary": root.join("app.so"),
            "out_dir": root.join("decompiled/app.so"),
            "name_contains": "ma'in",
        });
        let r = with_container(fake.clone(), async move { GhidraDecompile::new().run(args).await }).await;
        assert!(r.ok, "{}", r.data);
        assert_eq!(r.data["sample_files"][0], "main_00401000.c");
        let script = fake.ran.lock().unwrap()[0].clone();
        assert!(script.contains("analyzeHeadless"), "{script}");
        assert!(script.contains("-import '/workspace/app.so'"), "{script}");
        assert!(script.contains("'/workspace/decompiled/app.so' 'ma'\\''in'"), "the filter is one quoted word: {script}");
        assert!(script.contains("ExportDecompiled.java' <<'CN_CONTAINED_EOF'"), "{script}");
        assert!(script.contains("HOME=/tmp/cn_ghidra_"), "Ghidra's settings stay out of the project: {script}");
    }

    #[tokio::test]
    async fn an_output_folder_outside_the_shared_one_is_refused_and_not_made() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::write(root.join("app.so"), b"\x7fELF").unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let target = elsewhere.path().join("made-here");
        let fake = Arc::new(GhidraBox { root: root.clone(), ran: Mutex::new(vec![]) });
        let args = serde_json::json!({ "binary": root.join("app.so"), "out_dir": target });
        let r = with_container(fake.clone(), async move { GhidraDecompile::new().run(args).await }).await;
        assert!(!r.ok);
        assert!(r.data["error"].as_str().unwrap().contains("outside the folder"), "{}", r.data);
        assert!(!target.exists());
        assert!(fake.ran.lock().unwrap().is_empty(), "nothing ran");
    }

    /// Runs the real sandbox image (`CN_TEST_SANDBOX_IMAGE`, default
    /// `cn-sec-sandbox:v1`): compiles a small C program inside it, then
    /// decompiles it through the job container. Needs Docker. Run with
    /// `cargo test -p cn_core --lib live_sandbox_ghidra -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore]
    async fn live_sandbox_ghidra_decompiles_through_the_job_container() {
        use crate::sandbox::docker::{DockerSandbox, DockerSandboxConfig, SandboxContainer};
        let image = std::env::var("CN_TEST_SANDBOX_IMAGE").unwrap_or_else(|_| "cn-sec-sandbox:v1".into());
        let memory = std::env::var("CN_TEST_SANDBOX_MEMORY").unwrap_or_else(|_| DockerSandboxConfig::default().memory);
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let sandbox = DockerSandbox::new(DockerSandboxConfig { image, memory: memory.clone(), ..Default::default() });
        let id = format!("live-ghidra-{}", std::process::id());
        sandbox.launch(&id, &root).await.expect("launch the sandbox image");
        let build = sandbox
            .exec(&id, "printf 'int add(int a,int b){return a+b;}\\nint main(void){return add(2,3);}\\n' > /workspace/hello.c && gcc -O0 -o /workspace/hello /workspace/hello.c", Duration::from_secs(120))
            .await
            .unwrap();
        assert!(build.success(), "compile: {}{}", build.stdout, build.stderr);
        let container = Arc::new(SandboxContainer::new(sandbox.clone(), id.clone()).with_workdir(root.clone()));
        let args = serde_json::json!({ "binary": root.join("hello"), "out_dir": root.join("decompiled"), "name_contains": "add" });
        let started = std::time::Instant::now();
        let r = with_container(container, async move { GhidraDecompile::new().run(args).await }).await;
        sandbox.kill(&id).await;
        println!("memory {memory}: {:?} in {:.0}s", r.ok, started.elapsed().as_secs_f64());
        assert!(r.ok, "{}", r.data);
        let files: Vec<String> = std::fs::read_dir(root.join("decompiled")).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        let add = files.iter().find(|f| f.starts_with("add")).expect("add() was decompiled");
        let code = std::fs::read_to_string(root.join("decompiled").join(add)).unwrap();
        println!("{code}");
        assert!(code.contains("add"), "{code}");
        // Apple's x86-64 emulator (Rosetta) leaves `.cache/rosetta` when an
        // x86-64 image runs on an ARM Mac; that is the emulator, not Ghidra.
        let only_rosetta = |p: &std::path::Path| {
            std::fs::read_dir(p).map(|r| r.flatten().all(|e| e.file_name() == "rosetta")).unwrap_or(false)
        };
        let mut left: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|e| !(e.file_name() == ".cache" && only_rosetta(&e.path())))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(left, ["decompiled", "hello", "hello.c"], "Ghidra's own files stay out of the project");
    }
}

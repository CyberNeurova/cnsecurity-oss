//! The command-line tools assessments expect in the sandbox image
//! (`sandbox/Dockerfile`), grouped by area, and a check that runs inside it.

pub struct SandboxTool {
    /// The program name looked up on `PATH`.
    pub name: &'static str,
    pub area: &'static str,
    /// Why it may be missing on purpose.
    pub note: &'static str,
}

const fn t(name: &'static str, area: &'static str) -> SandboxTool {
    SandboxTool { name, area, note: "" }
}

pub const SANDBOX_TOOLS: &[SandboxTool] = &[
    t("httpx", "web"),
    t("nuclei", "web"),
    t("ffuf", "web"),
    t("subfinder", "web"),
    t("dnsx", "web"),
    t("alterx", "web"),
    t("sqlmap", "web"),
    t("nikto", "web"),
    t("gobuster", "web"),
    t("whatweb", "web"),
    t("wafw00f", "web"),
    t("chromium", "web"),
    t("socat", "web"),
    t("nmap", "network"),
    t("masscan", "network"),
    t("tcpdump", "network"),
    t("nc", "network"),
    t("semgrep", "code"),
    t("bandit", "code"),
    t("gitleaks", "code"),
    t("osv-scanner", "code"),
    t("trivy", "code"),
    SandboxTool { name: "rizin", area: "binary", note: "x86-64 images only: rizin publishes no ARM64 Linux build" },
    SandboxTool { name: "analyzeHeadless", area: "binary", note: "left out when the image is built with WITH_GHIDRA=0" },
    t("java", "binary"),
    t("apktool", "mobile"),
    t("jadx", "mobile"),
    t("aapt", "mobile"),
];

/// A POSIX shell script that prints `<name> ok` or `<name> missing` per tool.
/// The names are constants, so nothing outside this file reaches the shell.
pub fn check_script() -> String {
    let names: Vec<&str> = SANDBOX_TOOLS.iter().map(|t| t.name).collect();
    format!(
        "for t in {}; do if command -v \"$t\" >/dev/null 2>&1; then echo \"$t ok\"; else echo \"$t missing\"; fi; done",
        names.join(" ")
    )
}

/// The tools the script's output says are missing, in list order. A tool the
/// output doesn't mention counts as missing.
pub fn missing_from(output: &str) -> Vec<&'static SandboxTool> {
    let present: std::collections::HashSet<&str> = output
        .lines()
        .filter_map(|l| l.trim().strip_suffix(" ok"))
        .collect();
    SANDBOX_TOOLS.iter().filter(|t| !present.contains(t.name)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_check_script_names_every_tool_and_only_plain_names() {
        let script = check_script();
        for t in SANDBOX_TOOLS {
            assert!(script.contains(t.name), "{}", t.name);
            assert!(t.name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'), "{}", t.name);
        }
    }

    #[test]
    fn missing_tools_are_read_from_the_output() {
        let mut out: String = SANDBOX_TOOLS.iter().map(|t| format!("{} ok\n", t.name)).collect();
        assert!(missing_from(&out).is_empty());
        out = out.replace("rizin ok", "rizin missing").replace("trivy ok\n", "");
        let names: Vec<&str> = missing_from(&out).iter().map(|t| t.name).collect();
        assert_eq!(names, ["trivy", "rizin"]);
    }
}

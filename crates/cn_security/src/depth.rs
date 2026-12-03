//! How deep an engagement may test, set by the person in the project brief
//! and carried in the scope text (`Testing depth: …`), so a resumed run keeps
//! it. The default is today's evidence-led method.
//!
//! - **Passive:** public sources only; the scope guard turns active tools off.
//! - **Evidence-led:** targeted tests of hypotheses the evidence supports; no
//!   scanners, content discovery or port scans.
//! - **Full:** for authorised client work that wants breadth as well: rate-
//!   limited content discovery, top-port scans, curated scanner templates and
//!   subdomain discovery. Brute force and credential spraying stay banned, and
//!   scanner hits are leads until confirmed by hand (the proof rule applies).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Depth {
    Passive,
    Evidence,
    Full,
}

/// Tools the web pack bans for discovery and scanning, which full depth allows.
/// Brute-force tools are not here: they stay banned at every depth.
const OPENED_BY_FULL: &[&str] = &[
    "nmap", "masscan", "rustscan", "gobuster", "ffuf", "dirb", "dirsearch", "feroxbuster", "wfuzz", "nuclei", "nikto",
    "subfinder", "amass", "dnsx", "assetfinder", "findomain",
];

impl Depth {
    /// The depth a scope text names; evidence-led when it names none.
    pub fn from_scope(scope: &str) -> Self {
        let line = scope.lines().map(str::to_lowercase).find(|l| l.trim_start().starts_with("testing depth:"));
        match line {
            Some(l) if l.contains("full") => Depth::Full,
            Some(l) if l.contains("passive") => Depth::Passive,
            _ if scope.to_lowercase().contains("passive only") || scope.to_lowercase().contains("passive-only") => Depth::Passive,
            _ => Depth::Evidence,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Depth::Passive => "passive",
            Depth::Evidence => "evidence",
            Depth::Full => "full",
        }
    }

    /// A pack's policy at this depth: full lifts the discovery and scanner bans.
    pub fn policy(self, mut p: crate::policy::PackPolicy) -> crate::policy::PackPolicy {
        if self == Depth::Full {
            p.deny_commands.retain(|c| !OPENED_BY_FULL.contains(&c.as_str()));
            p.deny_tools.retain(|t| t != "NetworkRecon");
            p.reason = "Brute force and credential spraying are never part of this engagement, at any depth.".into();
        }
        p
    }

    /// What the planner and every step are told.
    pub fn prompt_line(self) -> &'static str {
        match self {
            Depth::Passive => "Testing depth: passive. Use public sources only (search, archives, certificates, \
                DNS, indexed scan data); send nothing to the target. Mark the active test cases `not_tested` with \
                the reason \"passive engagement\".",
            Depth::Evidence => "Testing depth: evidence-led. Test the hypotheses the evidence supports, one targeted \
                request at a time; no scanners, content discovery or port scans.",
            Depth::Full => "Testing depth: full. Beyond targeted tests, this engagement allows breadth, and this \
                overrides the pack's lines that ban scanning and enumeration: content discovery with a small \
                wordlist (ffuf or gobuster, `-rate 10`), the top 1000 TCP ports (nmap), curated scanner templates \
                (nuclei `-severity medium,high,critical -rl 10`) and subdomain discovery. Requests are paced per \
                host. Save each tool's output under agent-output/ and import it with Assets. A scanner hit is a \
                lead: confirm it by hand before FindingsWrite. Brute force and credential spraying stay banned.",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scope_text_carries_the_depth() {
        assert_eq!(Depth::from_scope("In scope:\n- shop.test\nTesting depth: full"), Depth::Full);
        assert_eq!(Depth::from_scope("In scope:\n- shop.test\nTesting depth: passive only"), Depth::Passive);
        assert_eq!(Depth::from_scope("shop.test, passive only"), Depth::Passive);
        assert_eq!(Depth::from_scope("In scope:\n- shop.test"), Depth::Evidence);
        assert_eq!(Depth::from_scope("Testing depth: evidence-led\nfull admin access given"), Depth::Evidence, "only the depth line decides");
    }

    #[test]
    fn full_depth_opens_scanning_but_never_brute_force() {
        let p = crate::policy::PackPolicy {
            deny_tools: vec!["NetworkRecon".into()],
            deny_commands: vec!["nmap".into(), "ffuf".into(), "nuclei".into(), "hydra".into(), "medusa".into(), "wpscan".into()],
            reason: "x".into(),
        };
        let full = Depth::Full.policy(p.clone());
        assert_eq!(full.deny_commands, ["hydra", "medusa", "wpscan"]);
        assert!(full.deny_tools.is_empty());
        assert_eq!(Depth::Evidence.policy(p.clone()).deny_commands.len(), 6, "evidence-led keeps the pack's bans");
    }
}

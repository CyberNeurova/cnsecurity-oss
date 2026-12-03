//! `cnsecurity approvals …`: CyberNeurova support's tool for protected-site
//! approvals (`cn_security::protected`).
//!
//! - `keygen --out <file>` makes a signing key. The private key goes to a new
//!   0600 file and never to the screen; the public key is printed, to build
//!   into releases (`CN_APPROVAL_PUBKEYS`) or give to a server's operator.
//! - `sign --key <file> --host <h> --days <n> --reason <text> [--owner <id>]`
//!   prints a code for the person to paste into the app.
//! - `check <code> [--public-key <b64>]` shows what a code grants, and whether
//!   this build (or that key) accepts it.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use cn_security::protected::{self, Approval};

pub fn usage() -> &'static str {
    "\
cnsecurity approvals — approvals for hospitals, schools and government sites

  cnsecurity approvals keygen --out <file>
      Make a signing key (CyberNeurova support only). The private key is
      written to <file> (0600, never printed); the public key is printed.
  cnsecurity approvals sign --key <file> --host <host|*.domain> --days <n>
                            --reason <text> [--owner <user or company id>]
      Print an approval code. Without --owner it holds for anyone who has it.
  cnsecurity approvals check <code> [--public-key <base64>]
      Show what a code grants and whether this build accepts it.

Hospitals, schools and government sites are blocked unless an approval
covers them. People ask for one at support@cyberneurova.com.
"
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path).with_context(|| format!("{} (it must not exist yet)", path.display()))?;
    std::io::Write::write_all(&mut f, bytes)?;
    Ok(())
}

/// A short id that is unique enough to name an approval in logs.
fn new_id(host: &str) -> String {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in host.bytes().chain(n.to_le_bytes()).chain(std::process::id().to_le_bytes()) {
        h = (h ^ b as u64).wrapping_mul(0x0100_0000_01b3);
    }
    format!("ap-{h:016x}")
}

/// Build an approval from the `sign` flags (the code is made by the caller).
pub fn approval_from(args: &[String], now: u64) -> Result<Approval> {
    let host = flag(args, "--host").context("--host is required (a host or *.domain)")?.trim().to_ascii_lowercase();
    let bare = host.strip_prefix("*.").unwrap_or(&host);
    if bare.is_empty() || !bare.contains('.') || !bare.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        bail!("--host {host:?} is not a host name or *.domain");
    }
    let days: u64 = flag(args, "--days").context("--days is required")?.parse().context("--days must be a number")?;
    if days == 0 || days > 366 {
        bail!("--days must be between 1 and 366");
    }
    let reason = flag(args, "--reason").context("--reason is required (what was approved and why)")?;
    if reason.trim().is_empty() {
        bail!("--reason is empty");
    }
    Ok(Approval {
        id: new_id(&host),
        host,
        owner: flag(args, "--owner").filter(|o| !o.trim().is_empty()),
        expires: now + days * 86_400,
        reason: reason.trim().to_string(),
        issued: now,
    })
}

pub fn run(args: &[String]) -> Result<i32> {
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let out = PathBuf::from(flag(args, "--out").context("--out <file> is required")?);
            let (pkcs8, public) = protected::keygen().map_err(anyhow::Error::msg)?;
            write_private(&out, &pkcs8)?;
            println!("private key: {} (keep it offline; never commit it)", out.display());
            println!("public key:  {public}");
            println!("Build releases with CN_APPROVAL_PUBKEYS={public}");
            Ok(0)
        }
        Some("sign") => {
            let key = PathBuf::from(flag(args, "--key").context("--key <file> is required")?);
            let pkcs8 = std::fs::read(&key).with_context(|| key.display().to_string())?;
            let a = approval_from(args, now())?;
            let code = protected::sign(&a, &pkcs8).map_err(anyhow::Error::msg)?;
            eprintln!(
                "approval {} for {} ({}), until {} (unix), reason: {}",
                a.id,
                a.host,
                a.owner.as_deref().unwrap_or("anyone with the code"),
                a.expires,
                a.reason
            );
            println!("{code}");
            Ok(0)
        }
        Some("check") => {
            let code = args.get(1).filter(|c| !c.starts_with("--")).context("check <code>")?;
            let mut keys = protected::built_in_keys();
            if let Some(k) = flag(args, "--public-key") {
                keys.extend(protected::parse_keys(&k));
            }
            match protected::verify(code, &keys) {
                Ok(a) => {
                    println!("valid: {} for {}", a.id, a.host);
                    println!("  for:     {}", a.owner.as_deref().unwrap_or("anyone with the code"));
                    println!("  expires: {} (unix){}", a.expires, if a.expires <= now() { " — EXPIRED" } else { "" });
                    println!("  reason:  {}", a.reason);
                    Ok(0)
                }
                Err(e) => {
                    eprintln!("not accepted: {e}");
                    Ok(1)
                }
            }
        }
        None | Some("-h") | Some("--help") => {
            print!("{}", usage());
            Ok(0)
        }
        Some(other) => bail!("unknown approvals command {other:?}\n{}", usage()),
    }
}

/// The approvals given with `--approval` that this build accepts.
pub fn accepted(codes: &[String]) -> Result<Vec<Approval>> {
    let keys = protected::built_in_keys();
    let mut out = Vec::new();
    for c in codes {
        let a = protected::verify(c, &keys).map_err(|e| anyhow::anyhow!("--approval: {e}"))?;
        if a.expires <= now() {
            bail!("--approval {}: expired; ask {} for a new one", a.id, protected::SUPPORT_EMAIL);
        }
        // The terminal runner has no account: only codes issued to anyone.
        if a.owner.is_some() {
            bail!("--approval {}: issued to an account; paste it into the app instead", a.id);
        }
        out.push(a);
    }
    Ok(out)
}

/// Refuse a run whose target or scope names a protected site no approval covers.
pub fn check_inputs(inputs: &[String], approvals: &[Approval]) -> Result<()> {
    let now = now();
    for text in inputs.iter().filter_map(|i| i.strip_prefix("target=").or_else(|| i.strip_prefix("scope="))) {
        for h in cn_security::scope::hosts_in(text) {
            if let Err(p) = protected::check_host(&h, approvals, now) {
                bail!("{}", p.refusal());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn sign_flags_are_checked() {
        let a = approval_from(&s(&["--host", "*.City.gov.uk", "--days", "30", "--reason", "Authorized test"]), 100).unwrap();
        assert_eq!(a.host, "*.city.gov.uk");
        assert_eq!(a.expires, 100 + 30 * 86_400);
        assert!(a.owner.is_none());
        assert!(approval_from(&s(&["--host", "x", "--days", "3", "--reason", "r"]), 0).is_err());
        assert!(approval_from(&s(&["--host", "a.gov", "--days", "0", "--reason", "r"]), 0).is_err());
        assert!(approval_from(&s(&["--host", "a.gov", "--days", "3"]), 0).is_err());
    }

    #[test]
    fn a_terminal_run_on_a_protected_site_is_refused() {
        let e = check_inputs(&s(&["target=https://portal.city.gov.uk", "scope=only that"]), &[]).unwrap_err();
        assert!(e.to_string().contains("support@cyberneurova.com"));
        assert!(check_inputs(&s(&["target=https://shop.test"]), &[]).is_ok());
        let a = Approval { id: "a".into(), host: "*.city.gov.uk".into(), owner: None, expires: u64::MAX, reason: "r".into(), issued: 0 };
        assert!(check_inputs(&s(&["target=https://portal.city.gov.uk"]), &[a]).is_ok());
    }

    #[test]
    fn keygen_never_overwrites_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        write_private(&p, b"one").unwrap();
        assert!(write_private(&p, b"two").is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"one");
    }
}

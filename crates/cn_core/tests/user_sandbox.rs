//! Live persistent user sandbox: tools, root installs, workspace survives.
//!
//! Ignored by default. Requires Docker and `cn-sec-sandbox:v1`:
//!   cargo test -p cn_core --test user_sandbox -- --ignored --nocapture

use std::time::Duration;

use cn_core::sandbox::user::UserSandbox;

#[tokio::test]
#[ignore = "needs docker + cn-sec-sandbox:v1"]
async fn a_user_sandbox_persists_its_tools_and_workspace() {
    let dir = tempfile::tempdir().expect("tempdir");
    let workspace = dir.path().join("workspace");
    let sandbox = UserSandbox::new(workspace.clone());

    let out = sandbox
        .exec(
            "id -u && command -v subfinder && nmap --version | head -2 && \
             echo persistent > /workspace/persist.txt",
            Duration::from_secs(120),
        )
        .await
        .expect("start + exec");
    eprintln!("[user_sandbox] first: {out:?}");
    // Every step ran: a missing tool would fail the chain, not just print an error.
    assert!(out.success(), "{out:?}");
    assert_eq!(out.stdout.lines().next(), Some("0"), "not root inside: {out:?}");
    let text = out.combined().to_lowercase();
    assert!(text.contains("/subfinder"), "{out:?}");
    assert!(text.contains("nmap version"), "{out:?}");
    assert!(!text.contains("permission denied"), "{out:?}");

    // The agent must be able to install a missing package, and it must persist.
    let out = sandbox
        .exec(
            "apt-get update -qq && apt-get install -y -qq --no-install-recommends tree >/dev/null 2>&1 && command -v tree",
            Duration::from_secs(180),
        )
        .await
        .expect("apt install");
    assert!(out.success(), "{out:?}");
    assert!(out.stdout.contains("/usr/bin/tree"), "{out:?}");

    // A second handle with the same workspace must reuse the same container
    // and see the workspace file.
    let again = UserSandbox::new(workspace);
    let out = again
        .exec(
            "cat /workspace/persist.txt && test -x /usr/local/bin/httpx && echo httpx-ok && command -v tree",
            Duration::from_secs(60),
        )
        .await
        .expect("reuse");
    assert!(out.success(), "{out:?}");
    assert!(out.stdout.contains("persistent"), "{out:?}");
    assert!(out.stdout.contains("httpx-ok"), "{out:?}");
    assert!(out.stdout.contains("/usr/bin/tree"), "the install did not persist: {out:?}");

    again.fix_permissions().await;
    again.remove().await;
}

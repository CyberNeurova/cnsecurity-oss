//! Live Docker sandbox: launch, exec inside `/workspace`, exit codes, time
//! limits, Stop, the orphan sweep, kill.
//!
//! Ignored by default. Requires Docker and the image:
//!   docker build -t cn-sec-sandbox:v1 -f sandbox/Dockerfile sandbox
//!   cargo test -p cn_core --test docker_sandbox -- --ignored --nocapture

use std::time::{Duration, Instant};

use cn_core::sandbox::docker::{DockerSandbox, DockerSandboxConfig};

/// How many processes in the container have exactly this command line.
/// Read from /proc so it needs no `ps`, and so the probe never counts itself.
async fn running(sandbox: &DockerSandbox, mission: &str, cmdline: &str) -> usize {
    let probe = format!(
        "for p in /proc/[0-9]*; do tr '\\0' ' ' < $p/cmdline 2>/dev/null; echo; done | grep -c '^{cmdline} $'"
    );
    let out = sandbox.exec(mission, &probe, Duration::from_secs(20)).await.expect("probe");
    out.stdout.trim().parse().unwrap_or_else(|_| panic!("probe output: {out:?}"))
}

async fn launched(mission: &str) -> (DockerSandbox, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("temp workdir");
    let sandbox = DockerSandbox::new(DockerSandboxConfig::default());
    sandbox.launch(mission, dir.path()).await.expect("launch sandbox");
    (sandbox, dir)
}

#[tokio::test]
#[ignore = "needs docker + cn-sec-sandbox:v1"]
async fn starts_execs_and_kills_a_container() {
    let dir = tempfile::tempdir().expect("temp workdir");
    std::fs::write(dir.path().join("hello.txt"), "from the host").unwrap();

    let sandbox = DockerSandbox::new(DockerSandboxConfig::default());
    let container = sandbox
        .launch("live-docker", dir.path())
        .await
        .expect("launch sandbox");

    let out = sandbox
        .exec(
            "live-docker",
            "cat /workspace/hello.txt; echo; pwd",
            Duration::from_secs(30),
        )
        .await
        .expect("exec in sandbox");
    eprintln!("[docker_sandbox] container={container} output={out:?}");
    assert!(out.success(), "{out:?}");
    assert!(out.stdout.contains("from the host"), "{out:?}");
    assert!(out.stdout.contains("/workspace"), "{out:?}");

    sandbox.kill("live-docker").await;
    assert!(
        sandbox
            .exec("live-docker", "true", Duration::from_secs(5))
            .await
            .is_err(),
        "a killed container must not fall back to the host"
    );
}

#[tokio::test]
#[ignore = "needs docker + cn-sec-sandbox:v1"]
async fn a_failing_command_reports_its_own_exit_code() {
    let (sandbox, _dir) = launched("live-exit").await;
    let out = sandbox
        .exec("live-exit", "echo out; echo err >&2; exit 7", Duration::from_secs(30))
        .await
        .expect("the command ran");
    assert_eq!(out.exit_code, Some(7), "{out:?}");
    assert!(!out.success());
    assert_eq!(out.stdout, "out\n");
    assert_eq!(out.stderr, "err\n");
    assert!(!out.timed_out);

    // The container vanishes behind our back: that is an error, not output.
    let name = sandbox.container_name("live-exit");
    let _ = tokio::process::Command::new("docker").args(["rm", "-f", &name]).output().await;
    let gone = sandbox.exec("live-exit", "true", Duration::from_secs(10)).await;
    assert!(gone.is_err(), "a missing container read as a result: {gone:?}");
    sandbox.kill("live-exit").await;
}

#[tokio::test]
#[ignore = "needs docker + cn-sec-sandbox:v1"]
async fn a_time_limit_kills_the_command_and_what_it_started() {
    let (sandbox, _dir) = launched("live-limit").await;
    let started = Instant::now();
    let out = sandbox
        .exec("live-limit", "sleep 311 & sleep 312; wait", Duration::from_secs(2))
        .await
        .expect("a time limit is a result, not an error");
    assert!(out.timed_out, "{out:?}");
    assert!(!out.success());
    assert!(started.elapsed() < Duration::from_secs(15), "took {:?}", started.elapsed());
    assert_eq!(running(&sandbox, "live-limit", "sleep 312").await, 0, "the command outlived its limit");
    assert_eq!(running(&sandbox, "live-limit", "sleep 311").await, 0, "its child outlived the limit");
    sandbox.kill("live-limit").await;
}

#[tokio::test]
#[ignore = "needs docker + cn-sec-sandbox:v1"]
async fn dropping_the_call_stops_the_command_in_the_container() {
    let (sandbox, _dir) = launched("live-stop").await;
    // A user Stop drops the future long before the command's own limit.
    let stopped = tokio::time::timeout(
        Duration::from_secs(2),
        sandbox.exec("live-stop", "sleep 322", Duration::from_secs(300)),
    )
    .await;
    assert!(stopped.is_err(), "the command should still have been running");
    let until = Instant::now() + Duration::from_secs(15);
    loop {
        if running(&sandbox, "live-stop", "sleep 322").await == 0 {
            break;
        }
        assert!(Instant::now() < until, "the command kept running after the call was dropped");
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    sandbox.kill("live-stop").await;
}

#[tokio::test]
#[ignore = "needs docker + cn-sec-sandbox:v1"]
async fn the_sweep_removes_dead_sessions_only() {
    let app = cn_core::identity::identity().app_id;
    let cfg = DockerSandboxConfig::default();

    // A live host's container: another session, launched by a process that is
    // still running (this one).
    let (live, _dir) = launched("live-sweep").await;
    let live_name = live.container_name("live-sweep");

    // A dead session's leftover, and a persistent sandbox with no session.
    let dead_name = format!("{app}-sweeptest-dead");
    let user_name = format!("{app}-sweeptest-user");
    for name in [&dead_name, &user_name] {
        let _ = tokio::process::Command::new("docker").args(["rm", "-f", name]).output().await;
    }
    let run = |name: String, labels: Vec<String>| {
        let image = cfg.image.clone();
        async move {
            let mut cmd = tokio::process::Command::new("docker");
            cmd.args(["run", "--detach", "--name", &name]);
            for l in &labels {
                cmd.args(["--label", l]);
            }
            cmd.args([&image, "sleep", "120"]);
            let out = cmd.output().await.expect("docker run");
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        }
    };
    run(
        dead_name.clone(),
        vec![
            format!("io.{app}.managed=true"),
            format!("io.{app}.session=a-dead-session"),
            format!("io.{app}.owner-pid={}", u32::MAX - 7),
        ],
    )
    .await;
    run(user_name.clone(), vec![format!("io.{app}.managed=true"), format!("io.{app}.user=true")]).await;

    let exists = |name: String| async move {
        tokio::process::Command::new("docker")
            .args(["inspect", "--format", "{{.Id}}", &name])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false)
    };

    // A freshly started host sweeps.
    let other = DockerSandbox::new(DockerSandboxConfig::default());
    let removed = other.sweep_orphans().await;
    assert!(removed >= 1, "the dead session's container was not swept");
    assert!(!exists(dead_name.clone()).await, "the dead session's container survived");
    assert!(exists(live_name).await, "a live host's container was removed");
    assert!(exists(user_name.clone()).await, "the persistent sandbox was removed");

    live.kill("live-sweep").await;
    let _ = tokio::process::Command::new("docker").args(["rm", "-f", &user_name]).output().await;
}

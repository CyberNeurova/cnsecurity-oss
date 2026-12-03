//! Live: the sandbox's recording proxy (`sandbox::recording`). Programs'
//! HTTP and HTTPS requests land in the run's log, numbered and paced per host,
//! and the commands can't rewrite what trusts the proxy.
//!
//! Ignored by default. Requires Docker and a sandbox image with the proxy:
//!   docker build -t cn-sec-sandbox:v1 -f sandbox/Dockerfile sandbox
//!   cargo test -p cn_core --test recording_proxy -- --ignored --nocapture
//! (`SANDBOX_IMAGE` picks another image.)

use std::sync::Arc;
use std::time::{Duration, Instant};

use cn_core::browser_net::NetLog;
use cn_core::sandbox::docker::{ContainerShell, DockerSandbox, DockerSandboxConfig, SandboxContainer};
use cn_core::sandbox::recording::{RecordingProxy, RecordingShell};

const T: Duration = Duration::from_secs(60);

#[tokio::test]
#[ignore = "needs docker + the sandbox image"]
async fn tool_traffic_is_recorded_numbered_and_paced() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = DockerSandboxConfig::default();
    if let Ok(image) = std::env::var("SANDBOX_IMAGE") {
        cfg.image = image;
    }
    let sandbox = DockerSandbox::new(cfg);
    sandbox.launch("live-recording", dir.path()).await.expect("launch sandbox");
    let plain: Arc<dyn ContainerShell> = Arc::new(SandboxContainer::new(sandbox.clone(), "live-recording".into()));
    let name = plain.docker_name().expect("a docker name");

    let proxy = RecordingProxy::for_container(&name, 2.0).await.expect("the image has the proxy");
    let log = NetLog::new();
    let shell = RecordingShell::new(plain.clone(), proxy.clone(), "run-1", None, log.clone());

    // A plain and a TLS server inside the container (self-signed: the proxy
    // accepts it, and the client trusts the proxy).
    let setup = "cd /tmp && openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -subj /CN=t -days 1 2>/dev/null \
        && (nohup python3 -m http.server 8000 >/dev/null 2>&1 &) \
        && (nohup python3 -c \"import http.server,ssl;s=http.server.HTTPServer(('0.0.0.0',8443),http.server.SimpleHTTPRequestHandler);c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain('c.pem','k.pem');s.socket=c.wrap_socket(s.socket,server_side=True);s.serve_forever()\" >/dev/null 2>&1 &) \
        && sleep 1 && hostname -i | cut -d' ' -f1";
    let ip = plain.exec_in_container(setup, T).await.unwrap().stdout.trim().to_string();
    assert!(!ip.is_empty());

    let started = Instant::now();
    let out = shell
        .exec_in_container(
            &format!("for i in 1 2 3; do curl -s -o /dev/null -w '%{{http_code}} ' http://{ip}:8000/; done; curl -s -o /dev/null -w '%{{http_code}}' https://{ip}:8443/"),
            T,
        )
        .await
        .unwrap();
    let took = started.elapsed();
    assert_eq!(out.stdout.trim(), "200 200 200 200", "{out:?}");
    // Two a second per host: the 2nd and 3rd plain requests waited.
    assert!(took >= Duration::from_millis(900), "not paced: {took:?}");

    tokio::time::sleep(Duration::from_millis(300)).await;
    let lines = log.summary_after(0, 10);
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert!(lines[0].starts_with(&format!("#1 GET http://{ip}:8000/ → 200")), "{lines:?}");
    assert!(lines[3].contains(&format!("https://{ip}:8443/ → 200")), "{lines:?}");

    // Another run in the same container keeps its own log.
    let other = NetLog::new();
    let shell2 = RecordingShell::new(plain.clone(), proxy.clone(), "run-2", None, other.clone());
    shell2.exec_in_container(&format!("curl -s -o /dev/null http://{ip}:8000/x"), T).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(other.summary_after(0, 5).len(), 1);
    assert_eq!(log.summary_after(4, 5).len(), 0);

    // The commands' user can't swap the CA bundle or reach the proxy's key.
    let tamper = shell
        .exec_in_container("echo x >> /tmp/cn-proxy-ca/bundle.pem; echo $?; cat /tmp/cn-proxy/conf/mitmproxy-ca.pem >/dev/null 2>&1; echo $?", T)
        .await
        .unwrap();
    assert_eq!(tamper.stdout.split_whitespace().collect::<Vec<_>>(), ["2", "1"], "{tamper:?}");

    drop((shell, shell2, proxy));
    sandbox.kill("live-recording").await;
}

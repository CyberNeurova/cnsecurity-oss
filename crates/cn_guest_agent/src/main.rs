//! CN Guest Agent — runs inside the Firecracker microVM.
//!
//! Listens on vsock port 52525. The host connects via the Firecracker vsock
//! UDS proxy (`CONNECT 52525\n`), then exchanges newline-delimited JSON.
//!
//! Protocol:
//!   host → one JSON request line
//!   agent → one JSON response line
//!   (connection closes after each exchange)
//!
//! This binary is compiled for the target architecture of the rootfs
//! (usually x86_64-unknown-linux-musl for a static binary), and embedded in
//! the base rootfs image at `/usr/local/bin/cn_guest_agent`. The rootfs init
//! starts it via `/etc/inittab` or a service manager.
//!
//! All vsock code is Linux-only; on other platforms the binary prints a
//! diagnostic and exits.

fn main() {
    #[cfg(target_os = "linux")]
    {
        linux::run();
    }
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("cn_guest_agent: only runs on Linux (AF_VSOCK)");
        std::process::exit(1);
    }
}

// ── Linux implementation ──────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
mod linux {
    use std::io::{BufRead, BufReader, Write};
    use std::os::fd::FromRawFd;

    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    use serde::{Deserialize, Serialize};

    const PORT: u32 = 52525;
    /// Maximum request size from host (4 MiB). Prevents host from OOM-ing us.
    const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
    const OUTPUT_CAP: usize = 256 * 1024;

    // ── Protocol types (mirror of firecracker_protocol.rs) ───────────────────

    #[derive(Debug, Deserialize)]
    #[serde(tag = "type", rename_all = "snake_case")]
    enum Request {
        Shell { id: String, cmd: String, cwd: String, timeout_ms: u64 },
        Read { id: String, path: String },
        Write { id: String, path: String, data: String },
        Ping { id: String },
    }

    #[derive(Debug, Serialize)]
    struct Response {
        id: String,
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stdout: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stderr: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
        #[serde(default)]
        timed_out: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        data: Option<String>,
    }

    impl Response {
        fn ok(id: &str) -> Self {
            Self { id: id.into(), ok: true, error: None, stdout: None, stderr: None, exit_code: None, timed_out: false, data: None }
        }
        fn err(id: &str, msg: &str) -> Self {
            Self { id: id.into(), ok: false, error: Some(msg.into()), stdout: None, stderr: None, exit_code: None, timed_out: false, data: None }
        }
    }

    // ── Vsock listener ────────────────────────────────────────────────────────

    pub fn run() {
        eprintln!("[cn_guest_agent] starting on vsock port {PORT}");
        let listen_fd = create_vsock_listener(PORT).unwrap_or_else(|e| {
            eprintln!("[cn_guest_agent] fatal: {e}");
            std::process::exit(1);
        });

        loop {
            let conn_fd = accept_vsock(listen_fd).unwrap_or_else(|e| {
                eprintln!("[cn_guest_agent] accept error: {e}");
                std::process::exit(1);
            });
            // Handle one request then close.
            handle_connection(conn_fd);
        }
    }

    fn handle_connection(fd: libc::c_int) {
        // SAFETY: fd is a valid connected socket fd from accept.
        let stream = unsafe { std::net::TcpStream::from_raw_fd(fd) };
        // We use BufReader/BufWriter over the raw fd via TcpStream.
        // Vsock behaves like TCP: stream, reliable, ordered.
        let mut reader = BufReader::new(&stream);
        let mut writer = std::io::BufWriter::new(&stream);

        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if line.len() > MAX_REQUEST_BYTES {
            return;
        }

        let resp = match serde_json::from_str::<Request>(line.trim_end()) {
            Err(e) => Response::err("?", &format!("parse: {e}")),
            Ok(req) => handle_request(req),
        };

        if let Ok(mut s) = serde_json::to_string(&resp) {
            s.push('\n');
            let _ = writer.write_all(s.as_bytes());
            let _ = writer.flush();
        }
    }

    fn handle_request(req: Request) -> Response {
        match req {
            Request::Ping { id } => Response::ok(&id),
            Request::Shell { id, cmd, cwd, timeout_ms } => run_shell(&id, &cmd, &cwd, timeout_ms),
            Request::Read { id, path } => read_file(&id, &path),
            Request::Write { id, path, data } => write_file(&id, &path, &data),
        }
    }

    fn run_shell(id: &str, cmd: &str, cwd: &str, timeout_ms: u64) -> Response {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let timeout = Duration::from_millis(timeout_ms.max(1000).min(600_000));

        let mut child = match Command::new("/bin/sh")
            .args(["-c", cmd])
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return Response::err(id, &format!("spawn: {e}")),
        };

        // Drain output on threads (deadlock-safe).
        let mut out_pipe = child.stdout.take();
        let mut err_pipe = child.stderr.take();
        let out_th = std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(p) = out_pipe.as_mut() {
                use std::io::Read;
                let mut tmp = vec![0u8; 8192];
                loop {
                    match p.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            if b.len() + n > OUTPUT_CAP { b.truncate(OUTPUT_CAP); break; }
                            b.extend_from_slice(&tmp[..n]);
                        }
                        Err(_) => break,
                    }
                }
            }
            String::from_utf8_lossy(&b).into_owned()
        });
        let err_th = std::thread::spawn(move || {
            let mut b = Vec::new();
            if let Some(p) = err_pipe.as_mut() {
                use std::io::Read;
                let mut tmp = vec![0u8; 8192];
                loop {
                    match p.read(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            if b.len() + n > OUTPUT_CAP { b.truncate(OUTPUT_CAP); break; }
                            b.extend_from_slice(&tmp[..n]);
                        }
                        Err(_) => break,
                    }
                }
            }
            String::from_utf8_lossy(&b).into_owned()
        });

        let deadline = Instant::now() + timeout;
        let (exit_code, timed_out) = loop {
            match child.try_wait() {
                Ok(Some(s)) => break (s.code(), false),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break (None, true);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    eprintln!("[cn_guest_agent] wait error: {e}");
                    break (None, false);
                }
            }
        };

        let stdout = out_th.join().unwrap_or_default();
        let stderr = err_th.join().unwrap_or_default();

        Response {
            id: id.into(),
            ok: true,
            error: None,
            stdout: Some(stdout),
            stderr: Some(stderr),
            exit_code,
            timed_out,
            data: None,
        }
    }

    fn read_file(id: &str, path: &str) -> Response {
        match std::fs::read(path) {
            Ok(bytes) => {
                let encoded = B64.encode(&bytes);
                Response { id: id.into(), ok: true, data: Some(encoded), ..Response::ok(id) }
            }
            Err(e) => Response::err(id, &format!("read {path}: {e}")),
        }
    }

    fn write_file(id: &str, path: &str, data_b64: &str) -> Response {
        let bytes = match B64.decode(data_b64) {
            Ok(b) => b,
            Err(e) => return Response::err(id, &format!("base64 decode: {e}")),
        };
        // Create parent dirs if needed.
        if let Some(parent) = std::path::Path::new(path).parent() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return Response::err(id, &format!("mkdir {}: {e}", parent.display()));
            }
        }
        match std::fs::write(path, &bytes) {
            Ok(()) => Response::ok(id),
            Err(e) => Response::err(id, &format!("write {path}: {e}")),
        }
    }

    // ── AF_VSOCK socket helpers ───────────────────────────────────────────────

    /// Create and bind a listening AF_VSOCK socket on `port`.
    fn create_vsock_listener(port: u32) -> Result<libc::c_int, String> {
        // SAFETY: standard POSIX socket API.
        let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
        if fd < 0 {
            return Err(format!("socket(AF_VSOCK): errno={}", errno()));
        }
        // Allow address reuse.
        unsafe {
            let one: libc::c_int = 1;
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR,
                &one as *const _ as *const libc::c_void,
                std::mem::size_of_val(&one) as libc::socklen_t);
        }
        let addr = sockaddr_vm(libc::VMADDR_CID_ANY, port);
        let r = unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if r < 0 {
            unsafe { libc::close(fd); }
            return Err(format!("bind vsock port {port}: errno={}", errno()));
        }
        let r = unsafe { libc::listen(fd, 128) };
        if r < 0 {
            unsafe { libc::close(fd); }
            return Err(format!("listen: errno={}", errno()));
        }
        Ok(fd)
    }

    /// Block until a client connects; return the accepted fd.
    fn accept_vsock(listen_fd: libc::c_int) -> Result<libc::c_int, String> {
        let conn_fd = unsafe {
            libc::accept(listen_fd, std::ptr::null_mut(), std::ptr::null_mut())
        };
        if conn_fd < 0 {
            Err(format!("accept: errno={}", errno()))
        } else {
            Ok(conn_fd)
        }
    }

    fn sockaddr_vm(cid: u32, port: u32) -> libc::sockaddr_vm {
        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = cid;
        addr.svm_port = port;
        addr
    }

    fn errno() -> i32 {
        unsafe { *libc::__errno_location() }
    }
}

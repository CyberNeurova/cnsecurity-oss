//! A child process's stdout/stderr, readable in a way that can be ABANDONED.
//!
//!
//! Here the child writes into a named pipe whose read end is OVERLAPPED, so the
//! read is truly async: dropping it closes it, and nothing is left behind.
//! Elsewhere, plain pipes already read asynchronously.
//!
//! Use: [`attach`] before `spawn`, drop the `Command` right after `spawn` (it
//! holds a copy of the write end, which would keep the pipe open), then
//! [`Pending::take`].

use tokio::io::AsyncRead;
use tokio::process::{Child, Command};

/// One output stream of a child.
pub type PipeReader = Box<dyn AsyncRead + Unpin + Send>;

/// The read ends, between `attach` and `take`.
#[derive(Default)]
pub struct Pending {
    #[cfg(windows)]
    out: Option<tokio::net::windows::named_pipe::NamedPipeServer>,
    #[cfg(windows)]
    err: Option<tokio::net::windows::named_pipe::NamedPipeServer>,
}

/// Point `cmd`'s stdout and stderr at fresh pipes. If a named pipe can't be made,
/// that stream falls back to an ordinary pipe (taken from the child as before).
pub fn attach(cmd: &mut Command) -> Pending {
    #[cfg(windows)]
    {
        let mut p = Pending::default();
        match windows::pair() {
            Ok((server, client)) => {
                cmd.stdout(std::process::Stdio::from(client));
                p.out = Some(server);
            }
            Err(e) => {
                log::warn!("[child_pipes] stdout: no named pipe ({e}); using an ordinary pipe");
                cmd.stdout(std::process::Stdio::piped());
            }
        }
        match windows::pair() {
            Ok((server, client)) => {
                cmd.stderr(std::process::Stdio::from(client));
                p.err = Some(server);
            }
            Err(e) => {
                log::warn!("[child_pipes] stderr: no named pipe ({e}); using an ordinary pipe");
                cmd.stderr(std::process::Stdio::piped());
            }
        }
        p
    }
    #[cfg(not(windows))]
    {
        cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
        Pending::default()
    }
}

impl Pending {
    /// The child's (stdout, stderr). Call after `spawn`, with the `Command` dropped.
    pub async fn take(self, child: &mut Child) -> (Option<PipeReader>, Option<PipeReader>) {
        #[cfg(windows)]
        {
            let out: Option<PipeReader> = match self.out {
                Some(s) => windows::connected(s).await,
                None => child.stdout.take().map(|s| Box::new(s) as PipeReader),
            };
            let err: Option<PipeReader> = match self.err {
                Some(s) => windows::connected(s).await,
                None => child.stderr.take().map(|s| Box::new(s) as PipeReader),
            };
            (out, err)
        }
        #[cfg(not(windows))]
        {
            (
                child.stdout.take().map(|s| Box::new(s) as PipeReader),
                child.stderr.take().map(|s| Box::new(s) as PipeReader),
            )
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    /// A connected pipe: the overlapped read end (ours) and a synchronous write
    /// end for the child. Needs a running tokio runtime (the read end registers
    /// with its reactor).
    pub(super) fn pair() -> std::io::Result<(NamedPipeServer, std::fs::File)> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let name = format!(
            r"\\.\pipe\cyberneurova-out-{}-{}-{nanos:x}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        // `first_pipe_instance`: fail rather than share a name someone else made.
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .access_inbound(true)
            .access_outbound(false)
            .reject_remote_clients(true)
            .max_instances(1)
            .in_buffer_size(64 * 1024)
            .create(&name)?;
        // Opened before any `connect`: the pipe is connected from here on.
        let client = std::fs::OpenOptions::new().write(true).open(&name)?;
        Ok((server, client))
    }

    /// The read end, ready to read. The child's end is already open, so this
    /// returns at once; it's still needed: until it's called, nothing is read.
    pub(super) async fn connected(server: NamedPipeServer) -> Option<super::PipeReader> {
        match tokio::time::timeout(std::time::Duration::from_secs(5), server.connect()).await {
            Ok(Ok(())) => Some(Box::new(server)),
            Ok(Err(e)) => {
                log::warn!("[child_pipes] the output pipe didn't connect: {e}");
                None
            }
            Err(_) => {
                log::warn!("[child_pipes] the output pipe didn't connect in 5 s");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn output_arrives_and_ends_when_the_child_exits() {
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo out-line & echo err-line 1>&2"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "echo out-line; echo err-line 1>&2"]);
            c
        };
        let pending = attach(&mut cmd);
        let mut child = cmd.spawn().unwrap();
        drop(cmd);
        let (out, err) = pending.take(&mut child).await;
        let (mut out, mut err) = (out.unwrap(), err.unwrap());
        let (mut o, mut e) = (String::new(), String::new());
        let read = async {
            out.read_to_string(&mut o).await.unwrap();
            err.read_to_string(&mut e).await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(10), read).await.expect("both streams ended");
        assert!(o.contains("out-line"), "stdout: {o:?}");
        assert!(e.contains("err-line"), "stderr: {e:?}");
        let _ = child.wait().await;
    }
}

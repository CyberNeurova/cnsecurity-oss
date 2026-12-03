//! Host ↔ guest-agent vsock command protocol.
//!
//! The host connects to the Firecracker-created vsock UDS
//! (`/tmp/cn-fc-{id}/vsock.sock`), sends `CONNECT 52525\n`, then exchanges
//! newline-delimited JSON messages on the resulting stream.
//!
//! Each request gets a unique `id`. The guest always echoes `id` back so the
//! host can match responses to requests when the channel is pipelined.

use serde::{Deserialize, Serialize};

/// A command sent from host to guest.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestRequest {
    /// Run a shell command inside the VM.
    Shell {
        id: String,
        /// Shell command string (passed to `/bin/sh -c`).
        cmd: String,
        /// Absolute working directory inside the VM.
        cwd: String,
        /// Wall-clock timeout in milliseconds.
        timeout_ms: u64,
    },
    /// Read a file inside the VM (returns base64-encoded bytes).
    Read {
        id: String,
        path: String,
    },
    /// Write a file inside the VM (data is base64-encoded).
    Write {
        id: String,
        path: String,
        data: String,
    },
    /// No-op ping to verify the channel is alive.
    Ping { id: String },
}

impl GuestRequest {
    pub fn id(&self) -> &str {
        match self {
            GuestRequest::Shell { id, .. }
            | GuestRequest::Read { id, .. }
            | GuestRequest::Write { id, .. }
            | GuestRequest::Ping { id } => id,
        }
    }
}

/// A response from guest to host.
#[derive(Debug, Serialize, Deserialize)]
pub struct GuestResponse {
    /// Echoed from the request.
    pub id: String,
    pub ok: bool,
    /// Set when `ok: false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    // Shell fields
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub timed_out: bool,
    // Read field (base64)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// The vsock port our guest agent listens on.
pub const GUEST_AGENT_PORT: u32 = 52525;
/// Guest CID assigned to the microVM by Firecracker.
pub const GUEST_CID: u32 = 4;
/// Maximum response size we read from the guest (16 MiB).
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

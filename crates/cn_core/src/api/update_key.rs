//! The public key updates are checked against.
//!
//! Separate from the Tools Center key (`plugins::verify::PLUGINS_PUBKEY`): that one
//! is kept apart, and a leak of it must not reach installers.
//! The private half of this key is held by the owner, offline, and never by a server.
//!
//! # Putting the real key in
//!
//! Run `scripts\update-key-gen.ps1` once. It writes the private key outside this
//! repo and prints the public key as 64 hex characters. Replace the value below with
//! it, and only it..
//!
//! While the placeholder is here, a build checks updates by SHA-256 only and logs a
//! warning, and `scripts\release-gate.ps1`, `scripts\tag-release.ps1` and the release
//! workflow refuse to ship it. Those three look for this exact line, so keep its form.

/// The placeholder, by name. Anything else that isn't a key fails closed.
pub const PLACEHOLDER: &str = "PLACEHOLDER-NOT-A-REAL-KEY";

pub const UPDATE_PUBKEY_HEX: &str = "3e67ffdc769f7e6822c056c3f8f2aca4f913615ff4d653b6e1d37b898c83d2e6";

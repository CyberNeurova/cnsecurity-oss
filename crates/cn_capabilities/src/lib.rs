//! L1 shared capabilities.
//!
//! These tools are usable by any mode (research, offensive, defensive) and by
//! generic tasks. They carry no engagement policy: scope, severity, findings
//! and reporting belong to L2 (`cn_security`).
//!
//! The binary tooling is deliberately separate from the mode packs:
//! - [`recon::BinaryRecon`] — decompiled-corpus hunt (reconkit)
//! - [`monitor::RuntimeMonitor`] — Frida live-process tracing
//!
//! Network/web/code recon adapters will land here as structured capabilities
//! with a common Observation schema.

pub mod code_recon;
pub mod common;
pub mod monitor;
pub mod network_recon;
pub mod observation;
pub mod recon;
pub mod tls_recon;
pub mod web_recon;

use std::sync::Arc;

use cn_core::tools::Tool;

/// Every shared capability tool the hosts should offer.
pub fn tools() -> Vec<Arc<dyn Tool>> {
    vec![
        Arc::new(recon::BinaryRecon::new()),
        Arc::new(monitor::RuntimeMonitor::new()),
        Arc::new(network_recon::NetworkRecon::new()),
        Arc::new(web_recon::WebRecon::new()),
        Arc::new(tls_recon::TlsRecon::new()),
        Arc::new(code_recon::CodeRecon::new()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_tools_are_named_and_tagged_recon() {
        let tools = tools();
        let names: Vec<&str> = tools.iter().map(|t| t.name()).collect();
        assert!(names.contains(&"BinaryRecon"), "{names:?}");
        assert!(names.contains(&"RuntimeMonitor"), "{names:?}");
        for tool in &tools {
            assert!(tool.tags().contains(&"recon"), "{} not recon", tool.name());
        }
    }
}

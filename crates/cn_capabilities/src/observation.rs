//! One observation schema shared by every recon capability.
//!
//! L1 reports **observations**, never findings. An open port or a missing header
//! is a fact; whether it is a vulnerability, its severity and its remediation
//! belong to L2 (`cn_security`).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ObservationKind {
    Asset,
    Service,
    Endpoint,
    Tls,
    CodeAsset,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Asset {
    /// domain | ip | url | repo | binary | package
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Service {
    pub host: String,
    pub port: u16,
    /// tcp | udp
    pub protocol: String,
    /// open | filtered | closed
    pub state: String,
    pub product: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Endpoint {
    pub url: String,
    pub method: String,
    pub status: Option<u16>,
    pub title: Option<String>,
    pub server: Option<String>,
    #[serde(default)]
    pub technologies: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsInfo {
    pub host: String,
    pub port: u16,
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub not_before: Option<String>,
    pub not_after: Option<String>,
    #[serde(default)]
    pub san: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Evidence {
    pub summary: String,
    /// Truncated tool output. Never the whole byte stream.
    pub excerpt: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Provenance {
    /// Capability id, e.g. `network-recon`.
    pub capability: String,
    /// Tool/adapter, e.g. `nmap`.
    pub tool: String,
    pub command: String,
    pub target: String,
    pub started_at: String,
    pub finished_at: String,
    /// True when the capability actively touched the target.
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub id: String,
    pub kind: ObservationKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset: Option<Asset>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<Service>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<Endpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsInfo>,
    pub evidence: Evidence,
    pub provenance: Provenance,
    pub confidence: Confidence,
}

impl Observation {
    pub fn asset(
        target: &str,
        capability: &str,
        tool: &str,
        command: &str,
        started: &str,
        active: bool,
        kind: &str,
        value: String,
    ) -> Self {
        Self {
            id: super::common::obs_id(),
            kind: ObservationKind::Asset,
            asset: Some(Asset {
                kind: kind.into(),
                value,
            }),
            service: None,
            endpoint: None,
            tls: None,
            evidence: Evidence {
                summary: format!("{tool} discovery"),
                excerpt: String::new(),
            },
            provenance: Provenance {
                capability: capability.into(),
                tool: tool.into(),
                command: command.into(),
                target: target.into(),
                started_at: started.into(),
                finished_at: super::common::now(),
                active,
            },
            confidence: Confidence::Medium,
        }
    }

    pub fn service(
        target: &str,
        capability: &str,
        tool: &str,
        command: &str,
        started: &str,
        active: bool,
        service: Service,
    ) -> Self {
        Self {
            id: super::common::obs_id(),
            kind: ObservationKind::Service,
            asset: None,
            service: Some(service),
            endpoint: None,
            tls: None,
            evidence: Evidence {
                summary: "service discovered".into(),
                excerpt: String::new(),
            },
            provenance: Provenance {
                capability: capability.into(),
                tool: tool.into(),
                command: command.into(),
                target: target.into(),
                started_at: started.into(),
                finished_at: super::common::now(),
                active,
            },
            confidence: Confidence::High,
        }
    }

    pub fn endpoint(
        target: &str,
        capability: &str,
        tool: &str,
        command: &str,
        started: &str,
        active: bool,
        endpoint: Endpoint,
    ) -> Self {
        Self {
            id: super::common::obs_id(),
            kind: ObservationKind::Endpoint,
            asset: None,
            service: None,
            endpoint: Some(endpoint),
            tls: None,
            evidence: Evidence {
                summary: "HTTP endpoint discovered".into(),
                excerpt: String::new(),
            },
            provenance: Provenance {
                capability: capability.into(),
                tool: tool.into(),
                command: command.into(),
                target: target.into(),
                started_at: started.into(),
                finished_at: super::common::now(),
                active,
            },
            confidence: Confidence::High,
        }
    }

    pub fn tls(
        target: &str,
        tool: &str,
        command: &str,
        started: &str,
        tls: TlsInfo,
    ) -> Self {
        Self {
            id: super::common::obs_id(),
            kind: ObservationKind::Tls,
            asset: None,
            service: None,
            endpoint: None,
            tls: Some(tls),
            evidence: Evidence {
                summary: "TLS certificate read".into(),
                excerpt: String::new(),
            },
            provenance: Provenance {
                capability: "tls-recon".into(),
                tool: tool.into(),
                command: command.into(),
                target: target.into(),
                started_at: started.into(),
                finished_at: super::common::now(),
                active: true,
            },
            confidence: Confidence::High,
        }
    }
}

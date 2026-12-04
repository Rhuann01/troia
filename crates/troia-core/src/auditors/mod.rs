pub mod api_auth;
pub mod attack_lab;
pub mod bundles;
pub mod database;
pub mod fingerprint;
pub mod headers;
pub mod supply_chain;

use crate::models::Asset;
use reqwest::Url;

#[derive(Debug, Clone)]
pub struct DiscoveredEvidence {
    pub kind: String,
    pub summary: String,
    pub payload_json: String,
    pub masked: bool,
}

#[derive(Debug, Clone)]
pub struct DiscoveredFinding {
    pub title: String,
    pub description: String,
    pub category: String,
    pub severity: String,
    pub tool: String,
    pub target: String,
    pub file_location: Option<String>,
    pub remediation: Option<String>,
    pub fingerprint: String,
    pub evidences: Vec<DiscoveredEvidence>,
}

pub fn make_fingerprint(parts: &[&str]) -> String {
    // Deterministic 64-bit FNV-1a hex fingerprint for deduplication
    let mut hash: u64 = 0xcbf29ce484222325;
    for part in parts {
        for b in part.as_bytes() {
            hash ^= *b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", hash)
}

pub fn is_url_in_whitelist(raw_url: &str, asset: &Asset) -> bool {
    if asset.whitelist.is_empty() {
        return true;
    }
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.to_lowercase();
    asset.whitelist.iter().any(|allowed| {
        let a = allowed.trim().to_lowercase();
        host_lower == a || host_lower.ends_with(&format!(".{}", a))
    })
}

pub fn build_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(8))
        .user_agent("Troia-AppSec/0.1 (Authorized Security Audit)")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

pub fn mask_secret(val: &str) -> String {
    let chars: Vec<char> = val.chars().collect();
    if chars.len() <= 10 {
        return "***".to_string();
    }
    let prefix: String = chars.iter().take(6).collect();
    let suffix: String = chars
        .iter()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{}...{}", prefix, suffix)
}

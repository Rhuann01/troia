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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_asset(whitelist: Vec<&str>) -> Asset {
        Asset {
            id: "asset-1".into(),
            name: "Test Asset".into(),
            prod_url: Some("https://example.com".into()),
            local_url: None,
            local_path: None,
            whitelist: whitelist.into_iter().map(String::from).collect(),
            scan_profile: "passive_prod".into(),
            tech_stack: Default::default(),
            auth_config: Default::default(),
            created_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn test_make_fingerprint_is_deterministic_and_delimited() {
        let fp1 = make_fingerprint(&["headers", "missing-csp", "https://example.com"]);
        let fp2 = make_fingerprint(&["headers", "missing-csp", "https://example.com"]);
        let fp3 = make_fingerprint(&["headersmissing-csp", "", "https://example.com"]);

        assert_eq!(fp1.len(), 16);
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp3);
    }

    #[test]
    fn test_is_url_in_whitelist_handles_subdomains_and_invalid_urls() {
        let asset = sample_asset(vec!["example.com", "api.internal.local"]);

        assert!(is_url_in_whitelist("https://example.com/login", &asset));
        assert!(is_url_in_whitelist("https://SUB.EXAMPLE.COM/v1", &asset));
        assert!(is_url_in_whitelist(
            "http://api.internal.local:8080/health",
            &asset
        ));

        // Suffix trick without dot boundary must be rejected
        assert!(!is_url_in_whitelist("https://evil-example.com/", &asset));
        assert!(!is_url_in_whitelist("https://attacker.org/", &asset));
        assert!(!is_url_in_whitelist("not-a-valid-url", &asset));
    }

    #[test]
    fn test_is_url_in_whitelist_allows_all_when_empty() {
        let asset = sample_asset(vec![]);
        assert!(is_url_in_whitelist("https://anything.example.org/", &asset));
    }

    #[test]
    fn test_mask_secret_redacts_short_and_long_values() {
        assert_eq!(mask_secret("short"), "***");
        assert_eq!(mask_secret("1234567890"), "***");
        assert_eq!(mask_secret("sk_live_abcdefghijklmnop"), "sk_liv...mnop");
        // Ensure multi-byte UTF-8 characters do not panic
        assert_eq!(mask_secret("chave_secreta_áéíóú_1234"), "chave_...1234");
    }
}

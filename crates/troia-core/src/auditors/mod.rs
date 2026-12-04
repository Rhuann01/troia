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
    let Ok(parsed) = Url::parse(raw_url) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_lower = host.trim_end_matches('.').to_lowercase();
    if host_lower.is_empty() {
        return false;
    }
    let normalized_whitelist: Vec<String> = asset
        .whitelist
        .iter()
        .map(|s| {
            s.trim()
                .trim_start_matches("*.")
                .trim_end_matches('.')
                .to_lowercase()
        })
        .filter(|s| !s.is_empty())
        .collect();

    if normalized_whitelist.is_empty() {
        return false;
    }

    normalized_whitelist
        .iter()
        .any(|allowed| host_lower == *allowed || host_lower.ends_with(&format!(".{}", allowed)))
}

pub fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

pub fn build_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Troia-AppSec/0.1 (Authorized Security Audit)")
        .build()
        .expect("Failed to build default HTTP client")
}

pub fn build_http_client_for_asset(asset: &Asset) -> reqwest::Client {
    let asset_clone = asset.clone();
    let policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.stop();
        }
        let target_url = attempt.url().as_str();
        if !is_url_in_whitelist(target_url, &asset_clone) {
            return attempt.stop();
        }
        if let Some(prev) = attempt.previous().last() {
            if prev.host_str() != attempt.url().host_str() {
                return attempt.stop();
            }
        }
        attempt.follow()
    });

    reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(8))
        .redirect(policy)
        .user_agent("Troia-AppSec/0.1 (Authorized Security Audit)")
        .build()
        .unwrap_or_else(|_| build_http_client())
}

pub async fn read_body_limited(mut resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf: Vec<u8> = Vec::with_capacity(max_bytes.min(16 * 1024));
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= max_bytes {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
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
    fn test_is_url_in_whitelist_fails_closed_when_empty() {
        let asset = sample_asset(vec![]);
        assert!(!is_url_in_whitelist(
            "https://anything.example.org/",
            &asset
        ));
        assert!(!is_url_in_whitelist(
            "file:///etc/passwd",
            &sample_asset(vec!["example.com"])
        ));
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

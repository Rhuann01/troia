use crate::auditors::{make_fingerprint, mask_secret, DiscoveredEvidence, DiscoveredFinding};
use crate::models::Asset;
use crate::tools::resolve_binary_path;
use reqwest::Url;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::process::Command;

async fn run_cmd_timeout(cmd: &str, args: &[&str], secs: u64) -> Option<String> {
    let bin = resolve_binary_path(cmd)?;
    let child = Command::new(bin).args(args).output();
    let out = tokio::time::timeout(Duration::from_secs(secs), child)
        .await
        .ok()?
        .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if stdout.trim().is_empty() {
        None
    } else {
        Some(stdout)
    }
}

pub fn parse_gitleaks_json(raw: &str, target: &str) -> Vec<DiscoveredFinding> {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    items
        .into_iter()
        .take(50)
        .map(|item| {
            let rule = item["RuleID"].as_str().unwrap_or("secret");
            let file = item["File"].as_str().unwrap_or("unknown");
            let line = item["StartLine"].as_i64().unwrap_or(0);
            let secret = item["Secret"].as_str().unwrap_or("");
            let masked = mask_secret(secret);
            DiscoveredFinding {
                title: format!("Secret Detected ({})", rule),
                description: format!(
                    "Gitleaks encontrou possível segredo '{}' no arquivo '{}' (linha {}).",
                    rule, file, line
                ),
                category: "Secrets & Frontend".into(),
                severity: "critical".into(),
                tool: "gitleaks".into(),
                target: target.into(),
                file_location: Some(format!("{}:{}", file, line)),
                remediation: Some(
                    "Remova a credencial do código/histórico Git, mova para variáveis de ambiente (.env) e rotacione a chave.".into(),
                ),
                fingerprint: make_fingerprint(&["gitleaks", rule, file, &line.to_string()]),
                evidences: vec![DiscoveredEvidence {
                    kind: "gitleaks".into(),
                    summary: format!("{}:{} ({})", file, line, masked),
                    payload_json: json!({ "rule": rule, "file": file, "line": line, "secret": masked }).to_string(),
                    masked: true,
                }],
            }
        })
        .collect()
}

pub fn parse_trivy_json(raw: &str, target: &str) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    let Ok(root) = serde_json::from_str::<Value>(raw) else {
        return findings;
    };
    let Some(results) = root["Results"].as_array() else {
        return findings;
    };

    for res in results {
        let res_target = res["Target"].as_str().unwrap_or(target);
        let Some(vulns) = res["Vulnerabilities"].as_array() else {
            continue;
        };
        for v in vulns.iter().take(40) {
            let sev_raw = v["Severity"].as_str().unwrap_or("LOW").to_lowercase();
            if sev_raw != "critical" && sev_raw != "high" {
                continue;
            }
            let cve = v["VulnerabilityID"].as_str().unwrap_or("CVE");
            let pkg = v["PkgName"].as_str().unwrap_or("package");
            let installed = v["InstalledVersion"].as_str().unwrap_or("?");
            let fixed = v["FixedVersion"].as_str().unwrap_or("sem correção");
            findings.push(DiscoveredFinding {
                title: format!("{} in {} ({})", cve, pkg, installed),
                description: v["Title"]
                    .as_str()
                    .unwrap_or("Dependência com vulnerabilidade conhecida.")
                    .to_string(),
                category: "Supply Chain & CVEs".into(),
                severity: sev_raw,
                tool: "trivy".into(),
                target: res_target.into(),
                file_location: Some(res_target.into()),
                remediation: Some(format!("Atualize '{}' para a versão '{}'.", pkg, fixed)),
                fingerprint: make_fingerprint(&["trivy", cve, pkg, res_target]),
                evidences: vec![DiscoveredEvidence {
                    kind: "trivy_cve".into(),
                    summary: format!("{} ({} -> {})", pkg, installed, fixed),
                    payload_json: json!({
                        "cve": cve,
                        "package": pkg,
                        "installed": installed,
                        "fixed": fixed
                    })
                    .to_string(),
                    masked: false,
                }],
            });
        }
    }
    findings
}

pub fn parse_semgrep_json(raw: &str, target: &str) -> Vec<DiscoveredFinding> {
    let Ok(root) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(results) = root["results"].as_array() else {
        return Vec::new();
    };

    results
        .iter()
        .take(50)
        .map(|r| {
            let check_id = r["check_id"].as_str().unwrap_or("semgrep-rule");
            let path = r["path"].as_str().unwrap_or("unknown");
            let line = r["start"]["line"].as_i64().unwrap_or(0);
            let msg = r["extra"]["message"]
                .as_str()
                .unwrap_or("Possível falha de segurança detectada pelo Semgrep.");
            let sev_raw = r["extra"]["severity"].as_str().unwrap_or("WARNING");
            let severity = match sev_raw {
                "ERROR" => "high",
                "WARNING" => "medium",
                _ => "low",
            };
            DiscoveredFinding {
                title: format!("SAST: {}", check_id.split('.').last().unwrap_or(check_id)),
                description: msg.to_string(),
                category: "Code & SAST".into(),
                severity: severity.into(),
                tool: "semgrep".into(),
                target: target.into(),
                file_location: Some(format!("{}:{}", path, line)),
                remediation: Some("Revise o padrão de código sinalizado e aplique validação/sanitização adequada.".into()),
                fingerprint: make_fingerprint(&["semgrep", check_id, path, &line.to_string()]),
                evidences: vec![DiscoveredEvidence {
                    kind: "sast".into(),
                    summary: format!("{}:{}", path, line),
                    payload_json: json!({ "rule": check_id, "path": path, "line": line }).to_string(),
                    masked: false,
                }],
            }
        })
        .collect()
}

pub fn parse_nuclei_jsonl(raw: &str) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    for line in raw.lines().take(60) {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let template_id = v["template-id"].as_str().unwrap_or("nuclei-template");
        let name = v["info"]["name"].as_str().unwrap_or(template_id);
        let sev = v["info"]["severity"].as_str().unwrap_or("info").to_lowercase();
        let matched_at = v["matched-at"].as_str().unwrap_or("");
        let desc = v["info"]["description"]
            .as_str()
            .unwrap_or("Achado detectado por template Nuclei.");

        findings.push(DiscoveredFinding {
            title: name.to_string(),
            description: desc.to_string(),
            category: "Web & DAST".into(),
            severity: sev,
            tool: "nuclei".into(),
            target: matched_at.to_string(),
            file_location: None,
            remediation: Some("Verifique a configuração ou CVE reportado pelo template Nuclei.".into()),
            fingerprint: make_fingerprint(&["nuclei", template_id, matched_at]),
            evidences: vec![DiscoveredEvidence {
                kind: "nuclei".into(),
                summary: format!("{} em {}", template_id, matched_at),
                payload_json: json!({ "template_id": template_id, "matched_at": matched_at }).to_string(),
                masked: false,
            }],
        });
    }
    findings
}

pub fn parse_nmap_open_ports(raw: &str, host: &str) -> Vec<DiscoveredFinding> {
    let mut open_ports = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.contains("/tcp") && trimmed.contains("open") {
            open_ports.push(trimmed.to_string());
        }
    }
    if open_ports.is_empty() {
        return Vec::new();
    }
    vec![DiscoveredFinding {
        title: format!("Open Network Ports Detected ({} ports on {})", open_ports.len(), host),
        description: format!(
            "Nmap detectou portas TCP abertas em '{}': {}",
            host,
            open_ports.join(" | ")
        ),
        category: "Recon & Network".into(),
        severity: "info".into(),
        tool: "nmap".into(),
        target: host.into(),
        file_location: None,
        remediation: Some("Confirme se apenas portas essenciais (80/443) estão expostas publicamente no firewall.".into()),
        fingerprint: make_fingerprint(&["nmap-ports", host]),
        evidences: vec![DiscoveredEvidence {
            kind: "nmap".into(),
            summary: format!("{} porta(s) aberta(s)", open_ports.len()),
            payload_json: json!({ "host": host, "ports": open_ports }).to_string(),
            masked: false,
        }],
    }]
}

pub async fn run_external_scanners(
    asset: &Asset,
    target_url: Option<&str>,
    profile: &str,
) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();

    if let Some(lp) = asset.local_path.as_deref() {
        if let Some(out) = run_cmd_timeout(
            "gitleaks",
            &["detect", "--source", lp, "--report-format", "json", "--report-path", "-", "--no-banner"],
            45,
        )
        .await
        {
            findings.extend(parse_gitleaks_json(&out, lp));
        }

        if let Some(out) = run_cmd_timeout("trivy", &["fs", lp, "--format", "json", "--quiet"], 90).await {
            findings.extend(parse_trivy_json(&out, lp));
        }

        if let Some(out) = run_cmd_timeout("semgrep", &["scan", "--json", "--quiet", lp], 90).await {
            findings.extend(parse_semgrep_json(&out, lp));
        }
    }

    if let Some(url) = target_url {
        let args: Vec<&str> = if profile == "passive_prod" {
            vec!["-u", url, "-jsonl", "-silent", "-severity", "critical,high,medium", "-tags", "exposure,misconfig,panel"]
        } else {
            vec!["-u", url, "-jsonl", "-silent", "-severity", "critical,high,medium"]
        };
        if let Some(out) = run_cmd_timeout("nuclei", &args, 120).await {
            findings.extend(parse_nuclei_jsonl(&out));
        }

        if let Ok(parsed) = Url::parse(url) {
            if let Some(host) = parsed.host_str() {
                if let Some(out) = run_cmd_timeout("nmap", &["-F", "--open", host], 45).await {
                    findings.extend(parse_nmap_open_ports(&out, host));
                }
            }
        }
    }

    findings
}

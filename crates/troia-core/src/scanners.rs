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
                title: format!("SAST: {}", check_id.split('.').next_back().unwrap_or(check_id)),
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
        let sev = v["info"]["severity"]
            .as_str()
            .unwrap_or("info")
            .to_lowercase();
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
            remediation: Some(
                "Verifique a configuração ou CVE reportado pelo template Nuclei.".into(),
            ),
            fingerprint: make_fingerprint(&["nuclei", template_id, matched_at]),
            evidences: vec![DiscoveredEvidence {
                kind: "nuclei".into(),
                summary: format!("{} em {}", template_id, matched_at),
                payload_json: json!({ "template_id": template_id, "matched_at": matched_at })
                    .to_string(),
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

    let only_cf_edge_ports = open_ports.iter().all(|line| {
        line.split('/')
            .next()
            .and_then(|p| p.trim().parse::<u16>().ok())
            .is_some_and(|port| matches!(port, 80 | 443 | 8080 | 8443))
    });
    let is_cloudflare_proxy =
        host.ends_with(".trycloudflare.com") || host.contains("cloudflare") || only_cf_edge_ports;

    let title = if is_cloudflare_proxy {
        format!(
            "Open Network Ports Detected ({} ports on {} - Possible Cloudflare Edge Proxy)",
            open_ports.len(),
            host
        )
    } else {
        format!(
            "Open Network Ports Detected ({} ports on {})",
            open_ports.len(),
            host
        )
    };

    let description = if is_cloudflare_proxy {
        format!(
            "Nmap detectou portas TCP abertas em '{}': {}. Nota: estas portas podem refletir o Cloudflare Edge Proxy (80/443/8080/8443) em vez das portas diretas do servidor de origem.",
            host,
            open_ports.join(" | ")
        )
    } else {
        format!(
            "Nmap detectou portas TCP abertas em '{}': {}",
            host,
            open_ports.join(" | ")
        )
    };

    vec![DiscoveredFinding {
        title,
        description,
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
            payload_json: json!({
                "host": host,
                "ports": open_ports,
                "possible_cloudflare_edge_proxy": is_cloudflare_proxy
            })
            .to_string(),
            masked: false,
        }],
    }]
}

pub struct ExternalScanOutput {
    pub findings: Vec<DiscoveredFinding>,
    pub discovered_urls: Vec<(String, String)>, // (url, source)
}

pub fn parse_katana_urls(raw: &str) -> Vec<String> {
    raw.lines()
        .map(|l| l.trim())
        .filter(|l| l.starts_with("http://") || l.starts_with("https://"))
        .take(60)
        .map(|s| s.to_string())
        .collect()
}

pub fn parse_checkov_json(raw: &str, target: &str) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    let Ok(root) = serde_json::from_str::<Value>(raw) else {
        return findings;
    };
    let blocks: Vec<&Value> = if let Some(arr) = root.as_array() {
        arr.iter().collect()
    } else {
        vec![&root]
    };
    for block in blocks {
        let Some(failed) = block
            .pointer("/results/failed_checks")
            .and_then(|v| v.as_array())
        else {
            continue;
        };
        for c in failed.iter().take(25) {
            let id = c["check_id"].as_str().unwrap_or("CKV");
            let name = c["check_name"].as_str().unwrap_or("IaC misconfiguration");
            let file = c["file_path"].as_str().unwrap_or(target);
            findings.push(DiscoveredFinding {
                title: format!("IaC ({}): {}", id, name),
                description: format!("Checkov detectou falha de configuração em '{}': {}", file, name),
                category: "Supply Chain & Infra".into(),
                severity: "medium".into(),
                tool: "checkov".into(),
                target: file.into(),
                file_location: Some(file.into()),
                remediation: Some("Ajuste a configuração do Dockerfile / Docker Compose / IaC conforme a regra Checkov.".into()),
                fingerprint: make_fingerprint(&["checkov", id, file]),
                evidences: vec![DiscoveredEvidence {
                    kind: "checkov".into(),
                    summary: format!("{} em {}", id, file),
                    payload_json: json!({ "check_id": id, "file": file, "name": name }).to_string(),
                    masked: false,
                }],
            });
        }
    }
    findings
}

pub async fn run_recon_discovery(
    target_url: &str,
    profile: &str,
) -> (Vec<DiscoveredFinding>, Vec<(String, String)>) {
    let mut findings = Vec::new();
    let mut urls: Vec<(String, String)> = Vec::new();

    // 1. Katana crawler (HTML + JS endpoints)
    if let Some(out) = run_cmd_timeout(
        "katana",
        &["-u", target_url, "-d", "2", "-jc", "-silent"],
        45,
    )
    .await
    {
        for u in parse_katana_urls(&out) {
            urls.push((u, "katana".into()));
        }
    }

    // 2. Feroxbuster fast probe on high-value hidden routes (in active_local or light list)
    let tmp_wl = std::env::temp_dir().join("troia_routes_wl.txt");
    let _ = std::fs::write(
        &tmp_wl,
        "admin\napi\napi/users\napi/orders\napi/config\napi/admin\napi/health\ndashboard\ngraphql\nswagger\nopenapi.json\nmetrics\ndebug\nbackup.zip\n",
    );
    let wl_str = tmp_wl.display().to_string();
    let depth = if profile == "active_local" { "2" } else { "1" };
    if let Some(out) = run_cmd_timeout(
        "feroxbuster",
        &[
            "-u",
            target_url,
            "-w",
            &wl_str,
            "-d",
            depth,
            "--silent",
            "--no-state",
            "-t",
            "10",
            "-s",
            "200,301,302,401,403",
        ],
        35,
    )
    .await
    {
        for line in out.lines().take(30) {
            let trimmed = line.trim();
            if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
                urls.push((trimmed.to_string(), "feroxbuster".into()));
            }
        }
    }

    // 3. Subfinder + HTTPx on non-localhost public domains
    if let Ok(parsed) = Url::parse(target_url) {
        if let Some(host) = parsed.host_str() {
            if host != "localhost"
                && host != "127.0.0.1"
                && host.contains('.')
                && !host.ends_with(".trycloudflare.com")
            {
                if let Some(sub_out) =
                    run_cmd_timeout("subfinder", &["-d", host, "-silent"], 30).await
                {
                    let subs: Vec<String> = sub_out
                        .lines()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .take(15)
                        .collect();
                    if subs.len() > 1 {
                        findings.push(DiscoveredFinding {
                            title: format!("Subdomains Discovered ({} on {})", subs.len(), host),
                            description: format!("Subfinder encontrou subdomínios ativos/registrados: {}", subs.join(", ")),
                            category: "Recon & Network".into(),
                            severity: "info".into(),
                            tool: "subfinder".into(),
                            target: host.into(),
                            file_location: None,
                            remediation: Some("Verifique se existem ambientes de staging/dev expostos sem proteção.".into()),
                            fingerprint: make_fingerprint(&["subfinder", host]),
                            evidences: vec![DiscoveredEvidence {
                                kind: "subfinder".into(),
                                summary: format!("{} subdomínio(s)", subs.len()),
                                payload_json: json!({ "domain": host, "subdomains": subs }).to_string(),
                                masked: false,
                            }],
                        });
                    }
                }
            }
        }
    }

    (findings, urls)
}

pub async fn run_external_scanners(
    asset: &Asset,
    target_url: Option<&str>,
    profile: &str,
) -> ExternalScanOutput {
    let mut findings = Vec::new();
    let mut discovered_urls = Vec::new();

    if let Some(lp) = asset.local_path.as_deref() {
        if let Some(out) = run_cmd_timeout(
            "gitleaks",
            &[
                "detect",
                "--source",
                lp,
                "--report-format",
                "json",
                "--report-path",
                "-",
                "--no-banner",
            ],
            45,
        )
        .await
        {
            findings.extend(parse_gitleaks_json(&out, lp));
        }

        if let Some(out) =
            run_cmd_timeout("trivy", &["fs", lp, "--format", "json", "--quiet"], 90).await
        {
            findings.extend(parse_trivy_json(&out, lp));
        }

        if let Some(out) = run_cmd_timeout("semgrep", &["scan", "--json", "--quiet", lp], 90).await
        {
            findings.extend(parse_semgrep_json(&out, lp));
        }

        if let Some(out) = run_cmd_timeout(
            "checkov",
            &["-d", lp, "-o", "json", "--quiet", "--compact"],
            60,
        )
        .await
        {
            findings.extend(parse_checkov_json(&out, lp));
        }
    }

    if let Some(url) = target_url {
        let (recon_findings, recon_urls) = run_recon_discovery(url, profile).await;
        findings.extend(recon_findings);
        discovered_urls.extend(recon_urls);

        let args: Vec<&str> = if profile == "passive_prod" {
            vec![
                "-u",
                url,
                "-jsonl",
                "-silent",
                "-severity",
                "critical,high,medium",
                "-tags",
                "exposure,misconfig,panel",
            ]
        } else {
            vec![
                "-u",
                url,
                "-jsonl",
                "-silent",
                "-severity",
                "critical,high,medium",
            ]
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

    ExternalScanOutput {
        findings,
        discovered_urls,
    }
}

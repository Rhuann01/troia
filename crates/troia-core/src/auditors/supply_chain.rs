use super::{make_fingerprint, DiscoveredEvidence, DiscoveredFinding};
use serde_json::{json, Value};
use std::path::Path;

fn is_full_commit_sha(ref_part: &str) -> bool {
    ref_part.len() == 40 && ref_part.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_uses_action(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    if trimmed.starts_with('#') {
        return None;
    }
    let without_dash = trimmed
        .strip_prefix("- ")
        .map(str::trim_start)
        .unwrap_or(trimmed);
    let rest = without_dash.strip_prefix("uses:")?;
    let before_comment = rest.split('#').next().unwrap_or(rest).trim();
    let unquoted = before_comment
        .trim_matches(|c| c == '"' || c == '\'')
        .trim();
    if unquoted.is_empty() {
        None
    } else {
        Some(unquoted)
    }
}

fn audit_workflow_file(path: &Path, findings: &mut Vec<DiscoveredFinding>) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return;
    };
    let file_str = path.display().to_string();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let code_line = trimmed.split('#').next().unwrap_or("").trim();
        if code_line.is_empty() {
            continue;
        }
        let lower = code_line.to_lowercase();

        // 1. Unpinned `uses:` without 40-char SHA (or sha256:<64-hex> for docker://)
        if let Some(action_ref) = extract_uses_action(code_line) {
            if !action_ref.starts_with("./") && !action_ref.starts_with("../") {
                let is_pinned = action_ref.split_once('@').is_some_and(|(_, ref_part)| {
                    if action_ref.starts_with("docker://") {
                        ref_part.strip_prefix("sha256:").is_some_and(|hex| {
                            hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                    } else {
                        is_full_commit_sha(ref_part)
                    }
                });

                if !is_pinned {
                    findings.push(DiscoveredFinding {
                        title: format!("Unpinned GitHub Action: {}", action_ref),
                        description: format!(
                            "O workflow '{}:{}' referencia '{}' sem fixar um commit SHA completo de 40 caracteres, expondo o CI a supply-chain compromise caso a tag seja alterada.",
                            file_str, line_num, action_ref
                        ),
                        category: "Supply Chain & Infra".into(),
                        severity: "medium".into(),
                        tool: "troia-supply-chain".into(),
                        target: file_str.clone(),
                        file_location: Some(format!("{}:{}", file_str, line_num)),
                        remediation: Some("Fixe todas as GitHub Actions com o commit SHA completo de 40 caracteres (ex.: actions/checkout@<40-char-sha>).".into()),
                        fingerprint: make_fingerprint(&["gha-unpinned", &file_str, &line_num.to_string(), action_ref]),
                        evidences: vec![DiscoveredEvidence {
                            kind: "workflow_yaml".into(),
                            summary: format!("Action não fixada por SHA em linha {}: {}", line_num, action_ref),
                            payload_json: json!({ "file": file_str, "line": line_num, "uses": action_ref }).to_string(),
                            masked: false,
                        }],
                    });
                }
            }
        }

        // 2. `permissions: write-all`
        if lower.contains("permissions:") && lower.contains("write-all") {
            findings.push(DiscoveredFinding {
                title: "GitHub Actions Workflow Uses 'permissions: write-all'".into(),
                description: format!(
                    "O workflow '{}:{}' concede 'permissions: write-all' ao GITHUB_TOKEN, ampliando o impacto de qualquer comprometimento no job.",
                    file_str, line_num
                ),
                category: "Supply Chain & Infra".into(),
                severity: "high".into(),
                tool: "troia-supply-chain".into(),
                target: file_str.clone(),
                file_location: Some(format!("{}:{}", file_str, line_num)),
                remediation: Some("Aplique o princípio do menor privilégio declarando apenas as permissões necessárias (ex.: contents: read).".into()),
                fingerprint: make_fingerprint(&["gha-write-all", &file_str, &line_num.to_string()]),
                evidences: vec![DiscoveredEvidence {
                    kind: "workflow_yaml".into(),
                    summary: format!("permissions: write-all na linha {}", line_num),
                    payload_json: json!({ "file": file_str, "line": line_num }).to_string(),
                    masked: false,
                }],
            });
        }

        // 3. `pull_request_target`
        if lower.contains("pull_request_target") {
            findings.push(DiscoveredFinding {
                title: "GitHub Actions Workflow Uses 'pull_request_target'".into(),
                description: format!(
                    "O workflow '{}:{}' utiliza o gatilho 'pull_request_target', que executa com segredos e permissões de escrita mesmo para PRs de forks externos.",
                    file_str, line_num
                ),
                category: "Supply Chain & Infra".into(),
                severity: "high".into(),
                tool: "troia-supply-chain".into(),
                target: file_str.clone(),
                file_location: Some(format!("{}:{}", file_str, line_num)),
                remediation: Some("Prefira 'pull_request' sem segredos ou garanta que código do fork nunca seja feito checkout/executado em 'pull_request_target'.".into()),
                fingerprint: make_fingerprint(&["gha-pr-target", &file_str, &line_num.to_string()]),
                evidences: vec![DiscoveredEvidence {
                    kind: "workflow_yaml".into(),
                    summary: format!("Gatilho pull_request_target na linha {}", line_num),
                    payload_json: json!({ "file": file_str, "line": line_num }).to_string(),
                    masked: false,
                }],
            });
        }
    }
}

fn audit_package_json(pkg_path: &Path, findings: &mut Vec<DiscoveredFinding>) {
    let Ok(content) = std::fs::read_to_string(pkg_path) else {
        return;
    };
    let Ok(parsed) = serde_json::from_str::<Value>(&content) else {
        return;
    };
    let Some(scripts) = parsed.get("scripts").and_then(|s| s.as_object()) else {
        return;
    };

    let file_str = pkg_path.display().to_string();
    for hook in [
        "preinstall",
        "install",
        "postinstall",
        "prepare",
        "prepublishOnly",
    ] {
        if let Some(cmd) = scripts.get(hook).and_then(|v| v.as_str()) {
            findings.push(DiscoveredFinding {
                title: format!("Lifecycle Install Script '{}' in package.json", hook),
                description: format!(
                    "O arquivo '{}' define script '{}' ('{}'), que é executado automaticamente durante 'npm install' e representa vetor comum de supply-chain.",
                    file_str, hook, cmd
                ),
                category: "Supply Chain & Infra".into(),
                severity: "medium".into(),
                tool: "troia-supply-chain".into(),
                target: file_str.clone(),
                file_location: Some(file_str.clone()),
                remediation: Some("Revise o script de ciclo de vida para garantir que é necessário e considere '--ignore-scripts' em ambientes de CI/CD.".into()),
                fingerprint: make_fingerprint(&["pkg-lifecycle-script", &file_str, hook]),
                evidences: vec![DiscoveredEvidence {
                    kind: "package_json".into(),
                    summary: format!("Script {}: {}", hook, cmd),
                    payload_json: json!({ "file": file_str, "script": hook, "command": cmd }).to_string(),
                    masked: false,
                }],
            });
        }
    }
}

pub fn audit_local_supply_chain(local_path: &str) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    let root = Path::new(local_path);
    if !root.exists() {
        return findings;
    }

    let workflows_dir = root.join(".github").join("workflows");
    if workflows_dir.exists() {
        if let Ok(entries) = std::fs::read_dir(&workflows_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                if ext == "yml" || ext == "yaml" {
                    audit_workflow_file(&p, &mut findings);
                }
            }
        }
    }

    let pkg_path = root.join("package.json");
    if pkg_path.exists() {
        audit_package_json(&pkg_path, &mut findings);
    }

    findings
}

use crate::models::ToolStatus;
use std::path::PathBuf;
use std::process::Command;

pub fn troia_bin_dir() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("troia").join("bin");
    std::fs::create_dir_all(&dir).ok();
    dir
}

pub fn resolve_binary_path(cmd: &str) -> Option<String> {
    let local_bin = troia_bin_dir().join(cmd);
    if local_bin.is_file() {
        return Some(local_bin.display().to_string());
    }
    if let Some(home) = dirs::home_dir() {
        let user_bin = home.join(".local").join("bin").join(cmd);
        if user_bin.is_file() {
            return Some(user_bin.display().to_string());
        }
    }
    let which = Command::new("which").arg(cmd).output().ok()?;
    if which.status.success() {
        let p = String::from_utf8_lossy(&which.stdout).trim().to_string();
        if !p.is_empty() {
            return Some(p);
        }
    }
    None
}

fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn extract_clean_version(raw: &str) -> Option<String> {
    let clean = strip_ansi(raw);
    for line in clean.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        // Skip ASCII art banners
        let is_art = t.chars().all(|c| {
            matches!(
                c,
                '_' | '-' | '|' | '/' | '\\' | ' ' | '.' | ',' | '(' | ')' | '`'
            )
        });
        if is_art {
            continue;
        }
        if t.contains("Version") || t.contains("version") || t.chars().any(|c| c.is_ascii_digit()) {
            return Some(t.to_string());
        }
    }
    None
}

fn check_binary(cmd: &str) -> (bool, Option<String>) {
    match resolve_binary_path(cmd) {
        Some(bin_path) => {
            let Ok(mut child) = Command::new(&bin_path)
                .arg("--version")
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
            else {
                return (false, None);
            };
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => {
                        let Ok(v) = child.wait_with_output() else {
                            return (false, None);
                        };
                        let stdout = String::from_utf8_lossy(&v.stdout);
                        let stderr = String::from_utf8_lossy(&v.stderr);
                        let combined = format!("{}\n{}", stdout, stderr);
                        let ver = extract_clean_version(&combined);
                        return (true, ver);
                    }
                    Ok(None) => {
                        if std::time::Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            return (true, None);
                        }
                        std::thread::sleep(std::time::Duration::from_millis(40));
                    }
                    Err(_) => return (false, None),
                }
            }
        }
        None => (false, None),
    }
}

pub fn install_tool_linux(tool_id: &str) -> Result<String, String> {
    let bin_dir = troia_bin_dir();
    let bin_dir_str = bin_dir.display().to_string();
    let npm_dir = dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("troia")
        .join("npm");
    let npm_dir_str = npm_dir.display().to_string();
    let testssl_dir_str = dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("troia")
        .join("testssl")
        .display()
        .to_string();

    let (script, extra_args): (String, Vec<String>) = match tool_id {
        "gitleaks" => (
            r#"TAG=$(curl -sSfL -o /dev/null -w '%{url_effective}' https://github.com/gitleaks/gitleaks/releases/latest | awk -F/ '{print $NF}') && VER=${TAG#v} && curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/${TAG}/gitleaks_${VER}_linux_x64.tar.gz" | tar -xz -C "$1" gitleaks && chmod +x "$1/gitleaks""#.to_string(),
            vec![bin_dir_str.clone()],
        ),
        "trivy" => (
            r#"curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b "$1""#.to_string(),
            vec![bin_dir_str.clone()],
        ),
        "semgrep" => (
            r#"if command -v uv >/dev/null 2>&1 || [ -x "$HOME/.local/bin/uv" ]; then UV=$(command -v uv || echo "$HOME/.local/bin/uv"); "$UV" tool install semgrep; elif command -v pipx >/dev/null 2>&1; then pipx install semgrep; else python3 -m pip install --user --upgrade semgrep; fi"#.to_string(),
            vec![],
        ),
        "checkov" => (
            r#"if command -v uv >/dev/null 2>&1 || [ -x "$HOME/.local/bin/uv" ]; then UV=$(command -v uv || echo "$HOME/.local/bin/uv"); "$UV" tool install --python 3.12 checkov; elif command -v pipx >/dev/null 2>&1; then pipx install checkov; else python3 -m pip install --user --upgrade checkov; fi"#.to_string(),
            vec![],
        ),
        "promptfoo" => {
            std::fs::create_dir_all(&npm_dir).ok();
            (
                r#"npm install --prefix "$1" promptfoo --no-audit --no-fund && ln -sf "$1/node_modules/.bin/promptfoo" "$2/promptfoo""#.to_string(),
                vec![npm_dir_str, bin_dir_str.clone()],
            )
        }
        "nuclei" | "subfinder" | "naabu" | "httpx" | "katana" | "dnsx" => {
            let repo = match tool_id {
                "nuclei" => "projectdiscovery/nuclei",
                "subfinder" => "projectdiscovery/subfinder",
                "naabu" => "projectdiscovery/naabu",
                "httpx" => "projectdiscovery/httpx",
                "dnsx" => "projectdiscovery/dnsx",
                _ => "projectdiscovery/katana",
            };
            (
                r#"URL=$(curl -sSf "https://api.github.com/repos/$1/releases/latest" | grep browser_download_url | grep linux_amd64.zip | head -n 1 | cut -d '"' -f 4) && TMP=$(mktemp -d) && curl -sSfL "$URL" -o "$TMP/tool.zip" && unzip -o "$TMP/tool.zip" "$2" -d "$3" && chmod +x "$3/$2" && rm -rf "$TMP""#.to_string(),
                vec![repo.to_string(), tool_id.to_string(), bin_dir_str.clone()],
            )
        }
        "trufflehog" => (
            r#"TAG=$(curl -sSfL -o /dev/null -w '%{url_effective}' https://github.com/trufflesecurity/trufflehog/releases/latest | awk -F/ '{print $NF}') && VER=${TAG#v} && curl -sSfL "https://github.com/trufflesecurity/trufflehog/releases/download/${TAG}/trufflehog_${VER}_linux_amd64.tar.gz" | tar -xz -C "$1" trufflehog && chmod +x "$1/trufflehog""#.to_string(),
            vec![bin_dir_str.clone()],
        ),
        "testssl.sh" | "testssl" => (
            r#"TAG=$(curl -sSfL -o /dev/null -w '%{url_effective}' https://github.com/testssl/testssl.sh/releases/latest | awk -F/ '{print $NF}') && rm -rf "$1" && mkdir -p "$1" && curl -sSfL "https://github.com/testssl/testssl.sh/archive/refs/tags/${TAG}.tar.gz" | tar -xz --strip-components=1 -C "$1" && chmod +x "$1/testssl.sh" && ln -sf "$1/testssl.sh" "$2/testssl.sh""#.to_string(),
            vec![testssl_dir_str, bin_dir_str.clone()],
        ),
        "mitmdump" => (
            r#"if command -v uv >/dev/null 2>&1 || [ -x "$HOME/.local/bin/uv" ]; then UV=$(command -v uv || echo "$HOME/.local/bin/uv"); "$UV" tool install mitmproxy; elif command -v pipx >/dev/null 2>&1; then pipx install mitmproxy; else python3 -m pip install --user --upgrade mitmproxy; fi"#.to_string(),
            vec![],
        ),
        "feroxbuster" => (
            r#"curl -sSfL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh | bash -s "$1""#.to_string(),
            vec![bin_dir_str.clone()],
        ),
        "nmap" => return Err("Instale o Nmap pelo gerenciador do sistema: sudo dnf install -y nmap".into()),
        _ => return Err(format!("Ferramenta desconhecida: {}", tool_id)),
    };

    let mut cmd = Command::new("bash");
    cmd.arg("-c").arg(&script).arg("--");
    for arg in &extra_args {
        cmd.arg(arg);
    }
    let out = cmd.output().map_err(|e| e.to_string())?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "Falha ao instalar {}: {}",
            tool_id,
            err.chars().take(240).collect::<String>()
        ));
    }

    let check_cmd = if tool_id == "testssl" {
        "testssl.sh"
    } else {
        tool_id
    };
    if resolve_binary_path(check_cmd).is_none() {
        return Err(format!(
            "{} terminou sem gerar o binário executável esperado.",
            tool_id
        ));
    }

    Ok(format!("{} instalado com sucesso!", tool_id))
}

pub fn list_tool_statuses() -> Vec<ToolStatus> {
    let mut tools = vec![
        ToolStatus {
            id: "troia-db".into(),
            name: "Troia Database & RLS Auditor".into(),
            category: "Database & Storage".into(),
            description: "Audita Supabase, Firebase, PocketBase, Appwrite, Convex, Postgres/MySQL/Mongo/Redis e Storage buckets.".into(),
            installed: true,
            version: Some("built-in 0.1.0".into()),
            native_builtin: true,
        },
        ToolStatus {
            id: "troia-bundles".into(),
            name: "Troia JS Bundle & SourceMap Scanner".into(),
            category: "Secrets & Frontend".into(),
            description: "Varre arquivos .js e .js.map servidos no ar buscando service_role, DATABASE_URL e tokens.".into(),
            installed: true,
            version: Some("built-in 0.1.0".into()),
            native_builtin: true,
        },
        ToolStatus {
            id: "troia-api".into(),
            name: "Troia API, IDOR & Cost-Bomb Auditor".into(),
            category: "API & Auth".into(),
            description: "Testa rotas sem auth, Next.js Server Actions, IDOR entre usuários e falta de rate-limit.".into(),
            installed: true,
            version: Some("built-in 0.1.0".into()),
            native_builtin: true,
        },
    ];

    let external = [
        (
            "nmap",
            "Nmap",
            "Recon & Network",
            "Scan rápido de portas abertas (-F --open) no host alvo.",
        ),
        (
            "naabu",
            "Naabu [Manual CLI]",
            "Recon & Network",
            "Descoberta rápida de portas TCP abertas (uso manual via CLI; não executado automaticamente).",
        ),
        (
            "subfinder",
            "Subfinder",
            "Recon & Network",
            "Enumeração passiva de subdomínios em domínios públicos.",
        ),
        (
            "dnsx",
            "DNSx [Manual CLI]",
            "Recon & Network",
            "Resolução e enumeração rápida de registros DNS (uso manual via CLI; não executado automaticamente).",
        ),
        (
            "httpx",
            "HTTPx [Manual CLI]",
            "Recon & Network",
            "Probe HTTP/S e detecção de stack (uso manual via CLI; não executado automaticamente).",
        ),
        (
            "feroxbuster",
            "Feroxbuster",
            "Recon & Network",
            "Fuzzing de rotas ocultas (/admin, /api, /swagger, backups).",
        ),
        (
            "katana",
            "Katana",
            "Web & DAST",
            "Crawler HTML e JS (-d 2 -jc) para mapear endpoints e rotas.",
        ),
        (
            "nuclei",
            "Nuclei",
            "Web & DAST",
            "Scanner DAST por templates (exposures, misconfigs, painéis e CVEs).",
        ),
        (
            "testssl.sh",
            "testssl.sh [Manual CLI]",
            "Web & DAST",
            "Auditoria de TLS/SSL, cifras fracas e certificados (uso manual via CLI; não executado automaticamente).",
        ),
        (
            "semgrep",
            "Semgrep",
            "Code & SAST",
            "Análise estática (SAST) multi-linguagem no código-fonte local.",
        ),
        (
            "gitleaks",
            "Gitleaks",
            "Secrets & Frontend",
            "Detecção de credenciais e chaves no repositório local e histórico Git.",
        ),
        (
            "trufflehog",
            "TruffleHog [Manual CLI]",
            "Secrets & Frontend",
            "Varredura de segredos verificados em Git/arquivos (uso manual via CLI; não executado automaticamente).",
        ),
        (
            "trivy",
            "Trivy",
            "Supply Chain & Infra",
            "Scan de CVEs em dependências e IaC via trivy fs no projeto local.",
        ),
        (
            "checkov",
            "Checkov",
            "Supply Chain & Infra",
            "Auditoria estática de IaC (Dockerfiles, Compose, Terraform e K8s).",
        ),
        (
            "mitmdump",
            "mitmproxy [Manual CLI]",
            "API & Auth",
            "Proxy interceptador headless para captura de tráfego HTTP/S e exportação HAR (uso manual via CLI).",
        ),
        (
            "promptfoo",
            "Promptfoo [Manual CLI]",
            "AI / LLM Security",
            "Avaliação e red-teaming de LLMs (uso manual via CLI; não executado automaticamente).",
        ),
    ];

    let results: Vec<ToolStatus> = std::thread::scope(|s| {
        let handles: Vec<_> = external
            .iter()
            .map(|&(cmd, name, cat, desc)| {
                s.spawn(move || {
                    let (installed, version) = check_binary(cmd);
                    ToolStatus {
                        id: cmd.into(),
                        name: name.into(),
                        category: cat.into(),
                        description: desc.into(),
                        installed,
                        version,
                        native_builtin: false,
                    }
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });
    tools.extend(results);

    tools
}

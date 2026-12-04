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
            let out = Command::new(&bin_path).arg("--version").output();
            match out {
                Ok(v) => {
                    let stdout = String::from_utf8_lossy(&v.stdout);
                    let stderr = String::from_utf8_lossy(&v.stderr);
                    let combined = format!("{}\n{}", stdout, stderr);
                    let ver = extract_clean_version(&combined);
                    (true, ver)
                }
                Err(_) => (false, None),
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

    let script = match tool_id {
        "gitleaks" => format!(
            "TAG=$(curl -sSfL -o /dev/null -w '%{{url_effective}}' https://github.com/gitleaks/gitleaks/releases/latest | awk -F/ '{{print $NF}}') && \
             VER=${{TAG#v}} && \
             curl -sSfL \"https://github.com/gitleaks/gitleaks/releases/download/${{TAG}}/gitleaks_${{VER}}_linux_x64.tar.gz\" | tar -xz -C '{}' gitleaks && chmod +x '{}/gitleaks'",
            bin_dir_str, bin_dir_str
        ),
        "trivy" => format!(
            "curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b '{}'",
            bin_dir_str
        ),
        "semgrep" => "if command -v uv >/dev/null 2>&1 || [ -x \"$HOME/.local/bin/uv\" ]; then UV=$(command -v uv || echo \"$HOME/.local/bin/uv\"); \"$UV\" tool install semgrep; elif command -v pipx >/dev/null 2>&1; then pipx install semgrep; else python3 -m pip install --user --upgrade semgrep; fi".to_string(),
        "checkov" => "if command -v uv >/dev/null 2>&1 || [ -x \"$HOME/.local/bin/uv\" ]; then UV=$(command -v uv || echo \"$HOME/.local/bin/uv\"); \"$UV\" tool install --python 3.12 checkov; elif command -v pipx >/dev/null 2>&1; then pipx install checkov; else python3 -m pip install --user --upgrade checkov; fi".to_string(),
        "promptfoo" => {
            std::fs::create_dir_all(&npm_dir).ok();
            format!(
                "npm install --prefix '{}' promptfoo --no-audit --no-fund && ln -sf '{}/node_modules/.bin/promptfoo' '{}/promptfoo'",
                npm_dir.display(),
                npm_dir.display(),
                bin_dir_str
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
            format!(
                "URL=$(curl -sSf https://api.github.com/repos/{}/releases/latest | grep browser_download_url | grep linux_amd64.zip | head -n 1 | cut -d '\"' -f 4) && \
                 TMP=$(mktemp -d) && curl -sSfL \"$URL\" -o \"$TMP/tool.zip\" && unzip -o \"$TMP/tool.zip\" '{}' -d '{}' && chmod +x '{}/{}' && rm -rf \"$TMP\"",
                repo, tool_id, bin_dir_str, bin_dir_str, tool_id
            )
        }
        "trufflehog" => format!(
            "TAG=$(curl -sSfL -o /dev/null -w '%{{url_effective}}' https://github.com/trufflesecurity/trufflehog/releases/latest | awk -F/ '{{print $NF}}') && \
             VER=${{TAG#v}} && \
             curl -sSfL \"https://github.com/trufflesecurity/trufflehog/releases/download/${{TAG}}/trufflehog_${{VER}}_linux_amd64.tar.gz\" | tar -xz -C '{}' trufflehog && chmod +x '{}/trufflehog'",
            bin_dir_str, bin_dir_str
        ),
        "testssl.sh" | "testssl" => {
            let install_dir = dirs::data_local_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join("troia")
                .join("testssl");
            let install_dir_str = install_dir.display().to_string();
            format!(
                "TAG=$(curl -sSfL -o /dev/null -w '%{{url_effective}}' https://github.com/testssl/testssl.sh/releases/latest | awk -F/ '{{print $NF}}') && \
                 rm -rf '{}' && mkdir -p '{}' && \
                 curl -sSfL \"https://github.com/testssl/testssl.sh/archive/refs/tags/${{TAG}}.tar.gz\" | tar -xz --strip-components=1 -C '{}' && \
                 chmod +x '{}/testssl.sh' && ln -sf '{}/testssl.sh' '{}/testssl.sh'",
                install_dir_str, install_dir_str, install_dir_str, install_dir_str, install_dir_str, bin_dir_str
            )
        }
        "mitmdump" => "if command -v uv >/dev/null 2>&1 || [ -x \"$HOME/.local/bin/uv\" ]; then UV=$(command -v uv || echo \"$HOME/.local/bin/uv\"); \"$UV\" tool install mitmproxy; elif command -v pipx >/dev/null 2>&1; then pipx install mitmproxy; else python3 -m pip install --user --upgrade mitmproxy; fi".to_string(),
        "feroxbuster" => format!(
            "curl -sSfL https://raw.githubusercontent.com/epi052/feroxbuster/main/install-nix.sh | bash -s '{}'",
            bin_dir_str
        ),
        "nmap" => return Err("Instale o Nmap pelo gerenciador do sistema: sudo dnf install -y nmap".into()),
        _ => return Err(format!("Ferramenta desconhecida: {}", tool_id)),
    };

    let out = Command::new("bash")
        .arg("-c")
        .arg(&script)
        .output()
        .map_err(|e| e.to_string())?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "Falha ao instalar {}: {}",
            tool_id,
            err.chars().take(240).collect::<String>()
        ));
    }

    if resolve_binary_path(tool_id).is_none() {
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
            "Naabu",
            "Recon & Network",
            "Descoberta rápida de portas TCP abertas para reconhecimento.",
        ),
        (
            "subfinder",
            "Subfinder",
            "Recon & Network",
            "Enumeração passiva de subdomínios em domínios públicos.",
        ),
        (
            "dnsx",
            "DNSx",
            "Recon & Network",
            "Resolução e enumeração rápida de registros DNS (A, AAAA, CNAME, MX, TXT).",
        ),
        (
            "httpx",
            "HTTPx",
            "Recon & Network",
            "Probe HTTP/S e detecção de stack tecnológica e status.",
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
            "testssl.sh",
            "Web & DAST",
            "Auditoria de TLS/SSL, cifras fracas, protocolos obsoletos e certificados.",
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
            "TruffleHog",
            "Secrets & Frontend",
            "Varredura de segredos verificados em repositórios Git e arquivos locais.",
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
            "mitmproxy (mitmdump)",
            "API & Auth",
            "Proxy interceptador headless para captura de tráfego HTTP/S e exportação HAR.",
        ),
        (
            "promptfoo",
            "Promptfoo",
            "AI / LLM Security",
            "Avaliação e red-teaming de LLMs (Prompt Injection, RAG leaks e OWASP LLM).",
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
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    tools.extend(results);

    tools
}

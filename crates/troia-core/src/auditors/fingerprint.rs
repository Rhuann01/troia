use super::{build_http_client, read_body_limited};
use std::path::Path;

fn push_unique(stack: &mut Vec<String>, label: &str) {
    if !stack.iter().any(|s| s == label) {
        stack.push(label.to_string());
    }
}

fn read_optional(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Detects Express/Node.js `send` weak ETag format: `W/"<hex-len>-<hex-mtime>"`
fn is_express_weak_etag(etag: &str) -> bool {
    let t = etag.trim();
    let Some(inner) = t
        .strip_prefix("w/\"")
        .or_else(|| t.strip_prefix("W/\""))
        .and_then(|s| s.strip_suffix('"'))
    else {
        return false;
    };
    let Some((a, b)) = inner.split_once('-') else {
        return false;
    };
    !a.is_empty()
        && b.len() >= 8
        && a.chars().all(|c| c.is_ascii_hexdigit())
        && b.chars().all(|c| c.is_ascii_hexdigit())
}

pub fn analyze_stack_signals(
    base_url: Option<&str>,
    headers: &[(String, String)],
    html_raw: &str,
    js_text: &str,
    local_path: Option<&str>,
) -> Vec<String> {
    let mut stack = Vec::new();
    let url_lower = base_url.unwrap_or("").to_lowercase();
    let html_blob = html_raw
        .chars()
        .take(64_000)
        .collect::<String>()
        .to_lowercase();
    let js_lower = js_text
        .chars()
        .take(256_000)
        .collect::<String>()
        .to_lowercase();

    let mut header_blob = String::new();
    let mut server_header: Option<String> = None;
    let mut powered_by_header: Option<String> = None;
    let mut etag_header: Option<String> = None;

    for (name, val) in headers {
        let lname = name.to_lowercase();
        let lval = val.to_lowercase();
        if lname == "server" && !val.trim().is_empty() {
            server_header = Some(val.trim().to_string());
        }
        if lname == "x-powered-by" && !val.trim().is_empty() {
            powered_by_header = Some(val.trim().to_string());
        }
        if lname == "etag" && !val.trim().is_empty() {
            etag_header = Some(val.trim().to_string());
        }
        header_blob.push_str(&lname);
        header_blob.push(':');
        header_blob.push_str(&lval);
        header_blob.push('\n');
    }

    // Local project manifest signals
    let mut pkg_json = String::new();
    let mut cargo_toml = String::new();
    let mut py_deps = String::new();
    let mut java_deps = String::new();
    let mut env_local = String::new();
    let mut root_opt: Option<&Path> = None;

    if let Some(lp) = local_path {
        let root = Path::new(lp);
        if root.exists() {
            root_opt = Some(root);
            pkg_json = read_optional(&root.join("package.json")).to_lowercase();
            cargo_toml = read_optional(&root.join("Cargo.toml")).to_lowercase();
            py_deps = format!(
                "{}\n{}",
                read_optional(&root.join("requirements.txt")),
                read_optional(&root.join("pyproject.toml"))
            )
            .to_lowercase();
            java_deps = format!(
                "{}\n{}",
                read_optional(&root.join("pom.xml")),
                read_optional(&root.join("build.gradle"))
            )
            .to_lowercase();
            env_local = format!(
                "{}\n{}",
                read_optional(&root.join(".env")),
                read_optional(&root.join(".env.local"))
            )
            .to_lowercase();
        }
    }

    let has_file = |name: &str| root_opt.is_some_and(|r| r.join(name).exists());
    let mut os_detected = false;
    let mut linux_inferred = false;

    // 1. OS / Infra / Proxy / Web Server
    if header_blob.contains("microsoft-iis")
        || header_blob.contains("asp.net")
        || header_blob.contains("win32")
        || header_blob.contains("win64")
    {
        push_unique(&mut stack, "OS: Windows Server");
        os_detected = true;
    }
    if header_blob.contains("ubuntu") {
        push_unique(&mut stack, "OS: Linux (Ubuntu)");
        os_detected = true;
    } else if header_blob.contains("debian") {
        push_unique(&mut stack, "OS: Linux (Debian)");
        os_detected = true;
    } else if header_blob.contains("alpine") {
        push_unique(&mut stack, "OS: Linux (Alpine)");
        os_detected = true;
    } else if header_blob.contains("centos")
        || header_blob.contains("red hat")
        || header_blob.contains("fedora")
    {
        push_unique(&mut stack, "OS: Linux (RHEL/Fedora)");
        os_detected = true;
    } else if header_blob.contains("linux") || header_blob.contains("unix") {
        push_unique(&mut stack, "OS: Linux");
        os_detected = true;
    }

    if header_blob.contains("cloudflare")
        || header_blob.contains("cf-ray:")
        || header_blob.contains("cf-cache-status:")
        || url_lower.contains(".trycloudflare.com")
        || url_lower.contains(".pages.dev")
    {
        push_unique(&mut stack, "Proxy/CDN: Cloudflare");
    }

    if header_blob.contains("heroku")
        || header_blob.contains("vegur")
        || url_lower.contains("herokuapp.com")
    {
        push_unique(&mut stack, "Infra: Heroku");
        if !os_detected {
            push_unique(&mut stack, "OS: Linux (Heroku Dyno)");
            os_detected = true;
        }
    }

    if header_blob.contains("x-vercel-id:")
        || header_blob.contains("server:vercel")
        || url_lower.contains(".vercel.app")
        || has_file("vercel.json")
    {
        push_unique(&mut stack, "Infra: Vercel");
        linux_inferred = true;
    }

    if header_blob.contains("x-amz-")
        || header_blob.contains("cloudfront")
        || header_blob.contains("amazons3")
        || header_blob.contains("awselb")
    {
        push_unique(&mut stack, "Infra: AWS");
        linux_inferred = true;
    }

    if header_blob.contains("google frontend")
        || header_blob.contains("x-cloud-trace-context")
        || url_lower.contains(".appspot.com")
    {
        push_unique(&mut stack, "Infra: Google Cloud / App Engine");
        linux_inferred = true;
    }

    let server_lower = server_header.as_deref().unwrap_or("").to_lowercase();
    let powered_lower = powered_by_header.as_deref().unwrap_or("").to_lowercase();

    if header_blob.contains("x-github-request-id:")
        || server_lower.contains("github.com")
        || url_lower.contains(".github.io")
    {
        push_unique(&mut stack, "Infra: GitHub Pages");
        linux_inferred = true;
    }

    if header_blob.contains("nginx") || has_file("nginx.conf") {
        push_unique(&mut stack, "Server: Nginx");
        linux_inferred = true;
    }
    if header_blob.contains("apache") {
        push_unique(&mut stack, "Server: Apache");
        linux_inferred = true;
    }
    if header_blob.contains("caddy") {
        push_unique(&mut stack, "Server: Caddy");
        linux_inferred = true;
    }
    if header_blob.contains("envoy") {
        push_unique(&mut stack, "Server: Envoy");
        linux_inferred = true;
    }
    if let Some(srv) = server_header {
        let lower_srv = srv.to_lowercase();
        if !lower_srv.contains("nginx")
            && !lower_srv.contains("apache")
            && !lower_srv.contains("cloudflare")
            && !lower_srv.contains("caddy")
            && !lower_srv.contains("envoy")
            && !lower_srv.contains("vercel")
            && !lower_srv.contains("heroku")
            && !lower_srv.contains("microsoft-iis")
        {
            push_unique(&mut stack, &format!("Server: {}", srv));
        }
    }
    if !os_detected && linux_inferred {
        push_unique(&mut stack, "OS: Linux (inferido)");
    }

    // 2. Backend / Runtime / API / Database
    if let Some(pb) = powered_by_header {
        push_unique(&mut stack, &format!("Backend: {}", pb));
    }

    if header_blob.contains("next.js")
        || header_blob.contains("x-nextjs-cache:")
        || html_blob.contains("__next_data__")
        || html_blob.contains("self.__next_f.push")
        || js_lower.contains("/_next/static/")
        || pkg_json.contains("\"next\"")
        || has_file("next.config.js")
        || has_file("next.config.mjs")
        || has_file("next.config.ts")
    {
        push_unique(&mut stack, "Backend: Next.js (Node.js)");
    }

    if header_blob.contains("x-powered-by:express")
        || header_blob.contains("connect.sid")
        || etag_header.as_deref().is_some_and(is_express_weak_etag)
        || pkg_json.contains("\"express\"")
    {
        push_unique(&mut stack, "Backend: Node.js / Express");
    }

    if pkg_json.contains("\"@nestjs/") {
        push_unique(&mut stack, "Backend: NestJS (Node.js)");
    }

    if pkg_json.contains("\"fastify\"") {
        push_unique(&mut stack, "Backend: Fastify (Node.js)");
    }

    if header_blob.contains("uvicorn") || py_deps.contains("fastapi") {
        push_unique(&mut stack, "Backend: Python / FastAPI");
    }

    if header_blob.contains("werkzeug") || py_deps.contains("flask") {
        push_unique(&mut stack, "Backend: Python / Flask");
    }

    if (header_blob.contains("csrftoken") && header_blob.contains("sessionid"))
        || py_deps.contains("django")
        || has_file("manage.py")
    {
        push_unique(&mut stack, "Backend: Python / Django");
    }

    if header_blob.contains("laravel_session") || has_file("artisan") {
        push_unique(&mut stack, "Backend: PHP / Laravel");
    } else if html_blob.contains("wp-content/") || html_blob.contains("wp-includes/") {
        push_unique(&mut stack, "Backend: WordPress / PHP");
    } else if powered_lower.contains("php")
        || header_blob.contains("phpsessid")
        || has_file("composer.json")
    {
        push_unique(&mut stack, "Backend: PHP");
    }

    if header_blob.contains("x-application-context")
        || header_blob.contains("jsessionid")
        || java_deps.contains("spring-boot")
    {
        push_unique(&mut stack, "Backend: Java / Spring Boot");
    }

    if header_blob.contains("asp.net") || header_blob.contains("x-aspnet-version") {
        push_unique(&mut stack, "Backend: ASP.NET");
    }

    if header_blob.contains("actix")
        || cargo_toml.contains("actix-web")
        || cargo_toml.contains("axum")
    {
        push_unique(&mut stack, "Backend: Rust (Actix/Axum)");
    }

    if header_blob.contains("postgrest")
        || js_lower.contains(".supabase.co")
        || pkg_json.contains("@supabase/")
        || env_local.contains("supabase")
        || has_file("supabase")
    {
        push_unique(&mut stack, "Banco/BaaS: Supabase / PostgREST");
    }

    if js_lower.contains("firebaseio.com")
        || js_lower.contains("firebaseapp.com")
        || pkg_json.contains("\"firebase\"")
        || has_file("firebase.json")
    {
        push_unique(&mut stack, "Banco/BaaS: Firebase");
    }

    if js_lower.contains("/graphql") || html_blob.contains("/graphql") {
        push_unique(&mut stack, "API: GraphQL");
    }
    if js_lower.contains("/api/") || js_lower.contains("/rest/") {
        push_unique(&mut stack, "API: REST / JSON");
    }

    // 3. Frontend / UI / Services (strict runtime signatures to avoid false positives!)
    if html_blob.contains("ng-version")
        || html_blob.contains("<app-root")
        || js_lower.contains("@angular/core")
        || js_lower.contains("ngreflect")
        || pkg_json.contains("\"@angular/core\"")
    {
        push_unique(&mut stack, "Frontend: Angular");
    }

    if js_lower.contains("react-dom")
        || js_lower.contains("__reactfiber")
        || js_lower.contains("__reactcontainer")
        || js_lower.contains("__react_devtools_global_hook__")
        || js_lower.contains("react.createelement")
        || js_lower.contains("jsx-runtime")
        || html_blob.contains("data-reactroot")
        || pkg_json.contains("\"react\"")
    {
        push_unique(&mut stack, "Frontend: React");
    }

    if html_blob.contains("__nuxt__")
        || html_blob.contains("/_nuxt/")
        || js_lower.contains("__vue__")
        || pkg_json.contains("\"vue\"")
        || pkg_json.contains("\"nuxt\"")
        || has_file("nuxt.config.ts")
        || has_file("nuxt.config.js")
    {
        push_unique(&mut stack, "Frontend: Vue / Nuxt");
    }

    if html_blob.contains("svelte-") || pkg_json.contains("\"svelte\"") {
        push_unique(&mut stack, "Frontend: Svelte");
    }

    if html_blob.contains("/@vite/")
        || js_lower.contains("import.meta.env")
        || pkg_json.contains("\"vite\"")
        || has_file("vite.config.ts")
        || has_file("vite.config.js")
        || has_file("vite.config.mjs")
    {
        push_unique(&mut stack, "Build: Vite");
    }

    if js_lower.contains("tailwindcss")
        || html_blob.contains("--tw-")
        || pkg_json.contains("\"tailwindcss\"")
        || has_file("tailwind.config.js")
        || has_file("tailwind.config.ts")
    {
        push_unique(&mut stack, "UI: Tailwind CSS");
    }

    if html_blob.contains("mat-typography")
        || js_lower.contains("@angular/material")
        || js_lower.contains("mat-toolbar")
    {
        push_unique(&mut stack, "UI: Angular Material");
    }

    if js_lower.contains("js.stripe.com")
        || js_lower.contains("pk_live_")
        || js_lower.contains("pk_test_")
        || pkg_json.contains("\"stripe\"")
    {
        push_unique(&mut stack, "Serviços: Stripe");
    }

    stack
}

pub async fn detect_tech_stack(
    base_url: Option<&str>,
    js_text: &str,
    local_path: Option<&str>,
) -> Vec<String> {
    let mut headers = Vec::new();
    let mut html_raw = String::new();

    if let Some(url) = base_url {
        let client = build_http_client();
        if let Ok(resp) = client.get(url).send().await {
            for (name, val) in resp.headers() {
                if let Ok(v) = val.to_str() {
                    headers.push((name.as_str().to_string(), v.to_string()));
                }
            }
            html_raw = read_body_limited(resp, 256 * 1024).await;
        }
    }

    let js_owned = js_text.to_string();
    let url_owned = base_url.map(str::to_string);
    let lp_owned = local_path.map(str::to_string);
    tokio::task::spawn_blocking(move || {
        analyze_stack_signals(
            url_owned.as_deref(),
            &headers,
            &html_raw,
            &js_owned,
            lp_owned.as_deref(),
        )
    })
    .await
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_angular_does_not_false_positive_react_and_detects_heroku_express() {
        let headers = vec![
            ("server".into(), "Heroku".into()),
            ("via".into(), "1.1 heroku-router".into()),
            ("etag".into(), "W/\"2700-1a224454080\"".into()),
        ];
        let html =
            "<!doctype html><html><body class='mat-typography'><app-root></app-root></body></html>";
        let js = "ReactiveFormsModule, @angular/core, fetch('/api/Products')";
        let stack = analyze_stack_signals(
            Some("https://demo.owasp-juice.shop"),
            &headers,
            html,
            js,
            None,
        );

        assert!(stack.iter().any(|s| s == "OS: Linux (Heroku Dyno)"));
        assert!(stack.iter().any(|s| s == "Infra: Heroku"));
        assert!(stack.iter().any(|s| s == "Backend: Node.js / Express"));
        assert!(stack.iter().any(|s| s == "Frontend: Angular"));
        assert!(stack.iter().any(|s| s == "UI: Angular Material"));
        assert!(stack.iter().any(|s| s == "API: REST / JSON"));
        assert!(!stack.iter().any(|s| s.contains("React")));
    }
}

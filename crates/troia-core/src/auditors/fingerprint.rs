use super::build_http_client;
use std::path::Path;

fn push_unique(stack: &mut Vec<String>, label: &str) {
    if !stack.iter().any(|s| s == label) {
        stack.push(label.to_string());
    }
}

fn read_optional(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

pub async fn detect_tech_stack(
    base_url: Option<&str>,
    js_text: &str,
    local_path: Option<&str>,
) -> Vec<String> {
    let mut stack = Vec::new();
    let mut header_blob = String::new();
    let mut html_blob = String::new();
    let url_lower = base_url.unwrap_or("").to_lowercase();

    if let Some(url) = base_url {
        let client = build_http_client();
        if let Ok(resp) = client.get(url).send().await {
            for (name, val) in resp.headers() {
                if let Ok(v) = val.to_str() {
                    header_blob.push_str(&name.as_str().to_lowercase());
                    header_blob.push(':');
                    header_blob.push_str(&v.to_lowercase());
                    header_blob.push('\n');
                }
            }
            if let Ok(body) = resp.text().await {
                html_blob = body.chars().take(64_000).collect::<String>().to_lowercase();
            }
        }
    }

    let js_lower = js_text.to_lowercase();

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

    // OS / Proxy / Server
    if header_blob.contains("cloudflare")
        || header_blob.contains("cf-ray:")
        || header_blob.contains("cf-cache-status:")
        || url_lower.contains(".trycloudflare.com")
        || url_lower.contains(".pages.dev")
    {
        push_unique(&mut stack, "Cloudflare");
    }

    if header_blob.contains("x-vercel-id:")
        || header_blob.contains("server:vercel")
        || url_lower.contains(".vercel.app")
        || has_file("vercel.json")
    {
        push_unique(&mut stack, "Vercel");
    }

    if header_blob.contains("nginx") || has_file("nginx.conf") {
        push_unique(&mut stack, "Nginx");
    }

    if header_blob.contains("apache") {
        push_unique(&mut stack, "Apache");
    }

    if header_blob.contains("microsoft-iis") || header_blob.contains("asp.net") {
        push_unique(&mut stack, "Windows / IIS");
    }

    if header_blob.contains("ubuntu") {
        push_unique(&mut stack, "Linux / Ubuntu");
    }

    if header_blob.contains("debian") {
        push_unique(&mut stack, "Linux / Debian");
    }

    if header_blob.contains("google frontend") || url_lower.contains(".appspot.com") {
        push_unique(&mut stack, "Google App Engine");
    }

    if header_blob.contains("vegur") || url_lower.contains("herokuapp.com") {
        push_unique(&mut stack, "Heroku");
    }

    if header_blob.contains("github.com") || url_lower.contains(".github.io") {
        push_unique(&mut stack, "GitHub Pages");
    }

    if html_blob.contains("ng-version")
        || html_blob.contains("app-root")
        || js_lower.contains("@angular")
    {
        push_unique(&mut stack, "Angular");
    }

    // Backend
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
        push_unique(&mut stack, "Next.js");
    }

    if header_blob.contains("x-powered-by:express") || pkg_json.contains("\"express\"") {
        push_unique(&mut stack, "Express");
    }

    if header_blob.contains("uvicorn") || py_deps.contains("fastapi") {
        push_unique(&mut stack, "FastAPI");
    }

    if header_blob.contains("csrftoken")
        || header_blob.contains("sessionid")
        || py_deps.contains("django")
        || has_file("manage.py")
    {
        push_unique(&mut stack, "Django");
    }

    if header_blob.contains("php")
        || header_blob.contains("phpsessid")
        || has_file("composer.json")
    {
        push_unique(&mut stack, "PHP");
    }

    if header_blob.contains("x-application-context")
        || header_blob.contains("jsessionid")
        || java_deps.contains("spring-boot")
    {
        push_unique(&mut stack, "Spring Boot");
    }

    if header_blob.contains("postgrest")
        || js_lower.contains(".supabase.co")
        || js_lower.contains("supabase")
        || pkg_json.contains("@supabase/")
        || env_local.contains("supabase")
        || has_file("supabase")
    {
        push_unique(&mut stack, "Supabase / PostgREST");
    }

    if header_blob.contains("actix")
        || cargo_toml.contains("actix-web")
        || cargo_toml.contains("axum")
    {
        push_unique(&mut stack, "Rust / Actix-Axum");
    }

    // Frontend / BaaS
    if js_lower.contains("react")
        || js_lower.contains("__react")
        || pkg_json.contains("\"react\"")
    {
        push_unique(&mut stack, "React");
    }

    if html_blob.contains("/@vite/")
        || js_lower.contains("import.meta.env")
        || pkg_json.contains("\"vite\"")
        || has_file("vite.config.ts")
        || has_file("vite.config.js")
        || has_file("vite.config.mjs")
    {
        push_unique(&mut stack, "Vite");
    }

    if html_blob.contains("__nuxt__")
        || html_blob.contains("/_nuxt/")
        || js_lower.contains("__vue__")
        || pkg_json.contains("\"vue\"")
        || pkg_json.contains("\"nuxt\"")
        || has_file("nuxt.config.ts")
        || has_file("nuxt.config.js")
    {
        push_unique(&mut stack, "Vue / Nuxt");
    }

    if js_lower.contains("tailwindcss")
        || html_blob.contains("--tw-")
        || pkg_json.contains("\"tailwindcss\"")
        || has_file("tailwind.config.js")
        || has_file("tailwind.config.ts")
    {
        push_unique(&mut stack, "Tailwind CSS");
    }

    if js_lower.contains("firebaseio.com")
        || js_lower.contains("firebaseapp.com")
        || pkg_json.contains("\"firebase\"")
        || has_file("firebase.json")
    {
        push_unique(&mut stack, "Firebase");
    }

    if js_lower.contains("js.stripe.com")
        || js_lower.contains("pk_live_")
        || js_lower.contains("pk_test_")
        || pkg_json.contains("\"stripe\"")
    {
        push_unique(&mut stack, "Stripe");
    }

    if js_lower.contains("auth0.com")
        || js_lower.contains("clerk.accounts")
        || js_lower.contains("__clerk")
        || pkg_json.contains("@clerk/")
        || pkg_json.contains("@auth0/")
    {
        push_unique(&mut stack, "Auth0 / Clerk");
    }

    if js_lower.contains("api.openai.com")
        || js_lower.contains("sk-proj-")
        || pkg_json.contains("\"openai\"")
        || py_deps.contains("openai")
    {
        push_unique(&mut stack, "OpenAI");
    }

    stack
}

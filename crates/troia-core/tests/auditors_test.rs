use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use troia_core::auditors::{bundles, database, headers, is_url_in_whitelist};
use troia_core::models::Asset;

async fn start_mock_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");

                let (status, headers_extra, body) = if path == "/.env" {
                    (
                        "200 OK",
                        "",
                        "DATABASE_URL=postgres://admin:pass@localhost/db",
                    )
                } else if path == "/app.js" {
                    (
                        "200 OK",
                        "Content-Type: application/javascript\r\n",
                        "const key='SUPABASE_SERVICE_ROLE_KEY_123456';",
                    )
                } else if path == "/app.js.map" {
                    (
                        "200 OK",
                        "",
                        "{\"version\":3,\"sources\":[\"app.ts\"],\"mappings\":\"AAAA\"}",
                    )
                } else if path == "/rest/v1/" {
                    (
                        "200 OK",
                        "Content-Type: application/json\r\n",
                        "{\"paths\":{\"/users\":{}}}",
                    )
                } else if path.starts_with("/rest/v1/users") {
                    (
                        "200 OK",
                        "Content-Type: application/json\r\nContent-Range: 0-1/42\r\n",
                        "[{\"id\":1,\"email\":\"a@test.com\",\"cpf\":\"123\"}]",
                    )
                } else {
                    (
                        "200 OK",
                        "Access-Control-Allow-Origin: https://evil-origin.example\r\nAccess-Control-Allow-Credentials: true\r\n",
                        "<html><script src=\"/app.js\"></script></html>",
                    )
                };

                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n{}\r\n{}",
                    status,
                    body.len(),
                    headers_extra,
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    format!("http://{}", addr)
}

#[tokio::test]
async fn test_headers_bundles_and_supabase_auditors() {
    let base_url = start_mock_server().await;

    let h_findings = headers::audit_headers_and_exposed_files(&base_url, "active_local").await;
    assert!(h_findings.iter().any(|f| f.title.contains("CORS")));
    assert!(h_findings.iter().any(|f| f.title.contains(".env")));

    let asset = Asset {
        id: "1".into(),
        name: "Mock".into(),
        local_path: None,
        local_url: Some(base_url.clone()),
        prod_url: None,
        whitelist: vec!["127.0.0.1".into()],
        scan_profile: "active_local".into(),
        auth_config: Default::default(),
        tech_stack: vec![],
        created_at: "".into(),
    };
    let b_res = bundles::audit_web_bundles(&base_url, &asset).await;
    assert!(b_res
        .findings
        .iter()
        .any(|f| f.title.contains("Service Role")));
    assert!(b_res
        .findings
        .iter()
        .any(|f| f.title.contains("Source Map")));

    let sb_findings = database::audit_supabase_exposure(&base_url, "fake-anon-key").await;
    assert!(sb_findings
        .iter()
        .any(|f| f.title.contains("users") && f.title.contains("42 rows")));
}

#[test]
fn test_whitelist_guardrail() {
    let asset = Asset {
        id: "1".into(),
        name: "Test".into(),
        local_path: None,
        local_url: None,
        prod_url: None,
        whitelist: vec!["meuapp.com".into(), "localhost".into()],
        scan_profile: "passive_prod".into(),
        auth_config: Default::default(),
        tech_stack: vec![],
        created_at: "".into(),
    };
    assert!(is_url_in_whitelist("https://api.meuapp.com/v1", &asset));
    assert!(is_url_in_whitelist("http://localhost:3000", &asset));
    assert!(!is_url_in_whitelist("https://outrosite.com", &asset));
}

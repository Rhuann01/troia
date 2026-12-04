use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use troia_core::auditors::api_auth::{
    audit_local_api_and_actions, audit_runtime_api_auth, DiscoveredRoute,
};
use troia_core::models::{Asset, AssetAuthConfig};

#[test]
fn test_local_nextjs_actions_cost_bomb_and_webhook() {
    let tmp = std::env::temp_dir().join(format!("troia_api_test_{}", std::process::id()));
    let api_chat = tmp.join("src/app/api/chat");
    let api_webhook = tmp.join("src/app/api/webhook");
    let actions_dir = tmp.join("src/app/actions");
    std::fs::create_dir_all(&api_chat).unwrap();
    std::fs::create_dir_all(&api_webhook).unwrap();
    std::fs::create_dir_all(&actions_dir).unwrap();

    std::fs::write(
        api_chat.join("route.ts"),
        "export async function POST(req: Request) { return Response.json({ ok: true }); }",
    )
    .unwrap();
    std::fs::write(
        api_webhook.join("route.ts"),
        "export async function POST(req: Request) { return Response.json({ paid: true }); }",
    )
    .unwrap();
    std::fs::write(
        actions_dir.join("deleteUser.ts"),
        "'use server';\nexport async function deleteUser(id: string) { return id; }",
    )
    .unwrap();

    let (findings, routes) = audit_local_api_and_actions(tmp.to_str().unwrap());
    assert_eq!(routes.len(), 2);
    assert!(findings.iter().any(|f| f.title.contains("Server Action")));
    assert!(findings.iter().any(|f| f.title.contains("Cost-Bomb")));
    assert!(findings.iter().any(|f| f.title.contains("Webhook")));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn test_runtime_idor_and_unauthenticated_api() {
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
                let path = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");

                let body = if path == "/api/orders/order_123" {
                    "{\"id\":\"order_123\",\"total\":999}"
                } else if path == "/api/public-data" {
                    "{\"users\":[1,2,3]}"
                } else if path == "/api/admin" {
                    "{\"admin\":true}"
                } else {
                    "not found"
                };
                let status = if body == "not found" {
                    "404 Not Found"
                } else {
                    "200 OK"
                };
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    let base_url = format!("http://{}", addr);
    let asset = Asset {
        id: "1".into(),
        name: "MockApp".into(),
        local_path: None,
        local_url: Some(base_url.clone()),
        prod_url: None,
        whitelist: vec!["127.0.0.1".into()],
        scan_profile: "active_local".into(),
        auth_config: AssetAuthConfig {
            user_a_token: Some("tok_a".into()),
            user_b_token: Some("tok_b".into()),
            sample_resource_id: Some("order_123".into()),
            ..Default::default()
        },
        tech_stack: vec![],
        created_at: "".into(),
    };

    let routes = vec![
        DiscoveredRoute {
            api_path: "/api/public-data".into(),
            file_path: "src/app/api/public-data/route.ts".into(),
        },
        DiscoveredRoute {
            api_path: "/api/orders/[id]".into(),
            file_path: "src/app/api/orders/[id]/route.ts".into(),
        },
    ];

    let findings = audit_runtime_api_auth(&base_url, &asset, &routes).await;
    assert!(findings
        .iter()
        .any(|f| f.title.contains("Unauthenticated API Route")));
    assert!(findings.iter().any(|f| f.title.contains("IDOR / BOLA")));
    assert!(findings.iter().any(|f| f.title.contains("/api/admin")));
}

#[tokio::test]
async fn test_password_auto_login_and_idor() {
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
                let path = req
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");

                let (status, body) = if path == "/api/login" {
                    ("200 OK", "{\"access_token\":\"auto_jwt_123\"}")
                } else if path == "/api/orders/ord_9" && req.contains("Bearer auto_jwt_123") {
                    ("200 OK", "{\"id\":\"ord_9\",\"secret\":\"leaked\"}")
                } else {
                    ("404 Not Found", "not found")
                };

                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    let base_url = format!("http://{}", addr);
    let asset = Asset {
        id: "2".into(),
        name: "LoginApp".into(),
        local_path: None,
        local_url: Some(base_url.clone()),
        prod_url: None,
        whitelist: vec!["127.0.0.1".into()],
        scan_profile: "active_local".into(),
        auth_config: AssetAuthConfig {
            auth_mode: Some("password".into()),
            login_url: Some("/api/login".into()),
            user_b_email: Some("b@test.com".into()),
            user_b_password: Some("pass123".into()),
            sample_resource_id: Some("ord_9".into()),
            ..Default::default()
        },
        tech_stack: vec![],
        created_at: "".into(),
    };

    let findings = audit_runtime_api_auth(&base_url, &asset, &[]).await;
    assert!(findings.iter().any(|f| f.title.contains("IDOR / BOLA")));
}

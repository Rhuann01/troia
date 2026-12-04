mod protocol;

use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;
use troia_core::db::Database;

#[tokio::main]
async fn main() {
    let db_path = Database::default_path();
    let _ = Database::open(&db_path).expect("Failed to initialize Troia SQLite database");

    let stdin = io::stdin();
    let stdout = Arc::new(Mutex::new(io::stdout()));
    let mut lines = BufReader::new(stdin).lines();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }
        let req = match serde_json::from_str::<Value>(&trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {}", e)
                    }
                });
                if let Ok(serialized) = serde_json::to_string(&err_resp) {
                    let mut out = stdout.lock().await;
                    let _ = out.write_all(serialized.as_bytes()).await;
                    let _ = out.write_all(b"\n").await;
                    let _ = out.flush().await;
                }
                continue;
            }
        };

        let db_p = db_path.clone();
        let out_handle = stdout.clone();
        tokio::spawn(async move {
            if let Some(resp) = protocol::handle_json_rpc(&db_p, &req).await {
                if let Ok(serialized) = serde_json::to_string(&resp) {
                    let mut out = out_handle.lock().await;
                    let _ = out.write_all(serialized.as_bytes()).await;
                    let _ = out.write_all(b"\n").await;
                    let _ = out.flush().await;
                }
            }
        });
    }
}

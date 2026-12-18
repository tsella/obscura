use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::{connect_async, tungstenite::Message};

type Ws = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
>;

async fn next_json(ws: &mut Ws, deadline: tokio::time::Instant) -> Value {
    loop {
        let frame = tokio::time::timeout_at(deadline, ws.next())
            .await
            .expect("timed out waiting for CDP frame")
            .expect("CDP connection closed")
            .unwrap();
        if let Message::Text(text) = frame {
            return serde_json::from_str(&text).unwrap();
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn fetch_request_paused_exposes_bounded_post_data_and_allows_blocking_mutations() {
    let fixture = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture_port = fixture.local_addr().unwrap().port();
    let graphql_reached = Arc::new(AtomicBool::new(false));
    let graphql_flag = Arc::clone(&graphql_reached);

    let cdp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cdp_port = cdp_listener.local_addr().unwrap().port();
    drop(cdp_listener);

    let payload = r#"{"query":"mutation { bookSlot(id: 1) { ok } }"}"#;
    let html = format!(
        r#"<!doctype html><html><body><script>
window.__result = fetch("/graphql", {{
  method: "POST",
  headers: {{ "Content-Type": "application/json" }},
  body: {payload_json}
}}).then(() => "allowed").catch(() => "blocked");
</script></body></html>"#,
        payload_json = serde_json::to_string(payload).unwrap(),
    );

    tokio::task::LocalSet::new()
        .run_until(async {
            let http_server = tokio::task::spawn_local(async move {
                loop {
                    let Ok((mut stream, _)) = fixture.accept().await else {
                        break;
                    };
                    let html = html.clone();
                    let graphql_flag = Arc::clone(&graphql_flag);
                    tokio::task::spawn_local(async move {
                        let mut buf = [0u8; 4096];
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        if req.contains("POST /graphql") {
                            graphql_flag.store(true, Ordering::SeqCst);
                            let body = r#"{"data":{"bookSlot":{"ok":true}}}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            return;
                        }
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                            html.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let cdp_server = tokio::task::spawn_local(async move {
                let _ = obscura_cdp::start_with_serve_options_limit_and_ready_file(
                    cdp_port,
                    "127.0.0.1",
                    None,
                    false,
                    None,
                    false,
                    None,
                    true,
                    obscura_cdp::DEFAULT_MAX_CONNECTIONS,
                    None,
                )
                .await;
            });

            let endpoint = format!("ws://127.0.0.1:{cdp_port}/devtools/browser");
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let (mut ws, _) = loop {
                match connect_async(&endpoint).await {
                    Ok(conn) => break conn,
                    Err(error) => {
                        assert!(
                            tokio::time::Instant::now() < deadline,
                            "CDP server did not start: {error}"
                        );
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            };

            ws.send(Message::Text(
                json!({
                    "id": 1,
                    "method": "Target.createTarget",
                    "params": { "url": "about:blank" },
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();

            let mut session_id = None;
            while session_id.is_none() {
                let msg = next_json(&mut ws, deadline).await;
                if msg["method"] == "Target.attachedToTarget" {
                    session_id = msg["params"]["sessionId"].as_str().map(str::to_string);
                }
            }
            let session_id = session_id.expect("auto-attached sessionId");

            ws.send(Message::Text(
                json!({
                    "id": 2,
                    "method": "Fetch.enable",
                    "sessionId": session_id,
                    "params": { "patterns": [{ "urlPattern": "*" }] },
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
            loop {
                let msg = next_json(&mut ws, deadline).await;
                if msg["id"].as_u64() == Some(2) {
                    assert!(msg.get("error").is_none(), "Fetch.enable failed: {msg}");
                    break;
                }
            }

            let target_url = format!("http://127.0.0.1:{fixture_port}/");
            ws.send(Message::Text(
                json!({
                    "id": 3,
                    "method": "Page.navigate",
                    "sessionId": session_id,
                    "params": { "url": target_url },
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();

            let mut next_id = 10u64;
            let mut saw_graphql_post_data: Option<String> = None;
            let mut navigate_done = false;
            while !(saw_graphql_post_data.is_some() && navigate_done) {
                let msg = next_json(&mut ws, deadline).await;
                if msg["id"].as_u64() == Some(3) {
                    assert!(msg.get("error").is_none(), "Page.navigate failed: {msg}");
                    navigate_done = true;
                    continue;
                }
                if msg["method"] == "Fetch.requestPaused" {
                    let req_id = msg["params"]["requestId"].as_str().unwrap().to_string();
                    let req = &msg["params"]["request"];
                    let url = req["url"].as_str().unwrap_or("");
                    if url.ends_with("/graphql") {
                        assert_eq!(req["method"], "POST");
                        assert_eq!(req["hasPostData"], json!(true));
                        let post_data = req["postData"]
                            .as_str()
                            .expect("POST requestPaused must expose postData")
                            .to_string();
                        assert_eq!(post_data, payload);
                        saw_graphql_post_data = Some(post_data);

                        ws.send(Message::Text(
                            json!({
                                "id": next_id,
                                "method": "Fetch.failRequest",
                                "sessionId": session_id,
                                "params": {
                                    "requestId": req_id,
                                    "errorReason": "BlockedByClient",
                                },
                            })
                            .to_string()
                            .into(),
                        ))
                        .await
                        .unwrap();
                        next_id += 1;
                    } else {
                        assert!(
                            req.get("postData").is_none(),
                            "GET document navigation must omit postData: {req}"
                        );
                        ws.send(Message::Text(
                            json!({
                                "id": next_id,
                                "method": "Fetch.continueRequest",
                                "sessionId": session_id,
                                "params": { "requestId": req_id },
                            })
                            .to_string()
                            .into(),
                        ))
                        .await
                        .unwrap();
                        next_id += 1;
                    }
                }
            }

            assert_eq!(saw_graphql_post_data.as_deref(), Some(payload));
            assert!(
                !graphql_reached.load(Ordering::SeqCst),
                "blocked GraphQL mutation must never reach the HTTP server"
            );

            ws.close(None).await.unwrap();
            cdp_server.abort();
            http_server.abort();
        })
        .await;
}

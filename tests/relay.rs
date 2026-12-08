use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use h2::client::SendRequest;
use http::Request;
use hyper::body::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use traceira_agent::allow::AllowList;
use traceira_agent::discover::Discovery;
use traceira_agent::relay::{self, Relay};
use traceira_agent::session;

static LOGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static LOG_INIT: OnceLock<()> = OnceLock::new();
static LOG_CAPTURE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn capture_logs() -> tokio::sync::MutexGuard<'static, ()> {
    // The global sink outlives each test, and the OS can reuse a test's port.
    let guard = LOG_CAPTURE.lock().await;
    LOG_INIT.get_or_init(|| {
        traceira_agent::log::set_sink(Box::new(|line| {
            if let Ok(mut logs) = LOGS.lock() {
                logs.push(line.to_string());
            }
        }));
    });
    LOGS.lock().expect("lock logs").clear();
    guard
}

fn get_audit_lines_for_port(port: u16) -> Vec<serde_json::Value> {
    let logs = LOGS.lock().expect("lock logs").clone();
    let mut matching = Vec::new();
    for line in logs {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&line)
            && val.get("event").and_then(|v| v.as_str()) == Some("connection")
            && val.get("port").and_then(|v| v.as_u64()) == Some(port as u64)
        {
            matching.push(val);
        }
    }
    matching
}

async fn wait_for_audit_line_for_port(port: u16, timeout: Duration) -> serde_json::Value {
    let start = std::time::Instant::now();
    loop {
        let lines = get_audit_lines_for_port(port);
        if let Some(line) = lines.into_iter().next() {
            return line;
        }
        if start.elapsed() >= timeout {
            panic!("timed out waiting for audit line for port {}", port);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn setup_h2_client(
    relay: Relay,
) -> (
    SendRequest<Bytes>,
    watch::Sender<bool>,
    tokio::task::JoinHandle<Result<(), String>>,
) {
    let (server_stream, client_stream) = tokio::io::duplex(1 << 20);
    let (stop_tx, stop_rx) = watch::channel(false);
    let relay = Arc::new(relay);
    let serve_handle = tokio::spawn(session::serve(
        server_stream,
        stop_rx,
        relay,
        Arc::new(Discovery::new(
            AllowList::parse(&["127.0.0.1/32".into()], None).expect("allow parse"),
            None,
        )),
    ));

    let (client, h2_conn) = h2::client::handshake(client_stream)
        .await
        .expect("h2 handshake failed");
    tokio::spawn(h2_conn);

    (client, stop_tx, serve_handle)
}

#[tokio::test]
async fn test_allowed() {
    let _logs = capture_logs().await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let target_port = listener.local_addr().expect("local addr").port();

    let target_handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 1024];
        let n = socket.read(&mut buf).await.expect("read");
        socket.write_all(&buf[..n]).await.expect("write");
        socket.shutdown().await.expect("shutdown");
    });

    let allow = AllowList::parse(&["127.0.0.0/8".into()], None).expect("allow parse");
    let relay = Relay::new(allow, None);
    let (mut client, stop_tx, serve_handle) = setup_h2_client(relay).await;

    let req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("127.0.0.1:{}", target_port))
        .body(())
        .expect("build request");

    let (response_fut, mut send_stream) = client.send_request(req, false).expect("send request");
    let (response, mut recv_stream) = response_fut.await.expect("await response").into_parts();

    assert_eq!(response.status, http::StatusCode::OK);
    assert_eq!(
        response
            .headers
            .get(relay::ADDRESS_HEADER)
            .expect("address header")
            .to_str()
            .expect("header str"),
        "127.0.0.1"
    );

    send_stream.reserve_capacity(5);
    send_stream
        .send_data(Bytes::from_static(b"hello"), true)
        .expect("send data");

    let mut body_bytes = Vec::new();
    while let Some(chunk) = recv_stream.data().await {
        let chunk = chunk.expect("read chunk");
        body_bytes.extend_from_slice(&chunk);
    }
    assert_eq!(body_bytes, b"hello");

    target_handle.await.expect("target task");

    let audit = wait_for_audit_line_for_port(target_port, Duration::from_secs(2)).await;
    assert_eq!(audit["result"], "ok");
    assert_eq!(audit["bytes_in"], 5);
    assert_eq!(audit["bytes_out"], 5);
    assert_eq!(audit["address"], "127.0.0.1");

    let opened = LOGS
        .lock()
        .expect("lock logs")
        .iter()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter(|v| v["event"] == "connection_open" && v["port"] == target_port)
        .count();
    assert_eq!(opened, 1, "one connection_open line for the tunnel");

    let _ = stop_tx.send(true);
    let _ = serve_handle.await;
}

#[tokio::test]
async fn test_address_outside() {
    let _logs = capture_logs().await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let target_port = listener.local_addr().expect("local addr").port();

    let (accept_tx, accept_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        tokio::select! {
            res = listener.accept() => {
                let _ = accept_tx.send(true);
                let _ = res;
            }
            _ = tokio::time::sleep(Duration::from_millis(300)) => {
                let _ = accept_tx.send(false);
            }
        }
    });

    let allow = AllowList::parse(&["127.0.0.2/32".into()], None).expect("allow parse");
    let relay = Relay::new(allow, None);
    let (mut client, stop_tx, serve_handle) = setup_h2_client(relay).await;

    let req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("127.0.0.1:{}", target_port))
        .body(())
        .expect("build request");

    let (response_fut, _) = client.send_request(req, false).expect("send request");
    let response = response_fut.await.expect("await response");

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .headers()
            .get(relay::REFUSAL_HEADER)
            .expect("refusal header")
            .to_str()
            .expect("header str"),
        "not_allowed"
    );

    let accepted = accept_rx.await.expect("accept result");
    assert!(!accepted, "listener must not have accepted a connection");

    let audit = wait_for_audit_line_for_port(target_port, Duration::from_secs(1)).await;
    assert_eq!(audit["result"], "not_allowed");
    assert_eq!(audit["address"], "127.0.0.1");

    let _ = stop_tx.send(true);
    let _ = serve_handle.await;
}

#[tokio::test]
async fn test_port_outside() {
    let _logs = capture_logs().await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let target_port = listener.local_addr().expect("local addr").port();

    let allow =
        AllowList::parse(&["127.0.0.0/8".into()], Some(&["1-10".into()])).expect("allow parse");
    let relay = Relay::new(allow, None);
    let (mut client, stop_tx, serve_handle) = setup_h2_client(relay).await;

    let req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("127.0.0.1:{}", target_port))
        .body(())
        .expect("build request");

    let (response_fut, _) = client.send_request(req, false).expect("send request");
    let response = response_fut.await.expect("await response");

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .headers()
            .get(relay::REFUSAL_HEADER)
            .expect("refusal header")
            .to_str()
            .expect("header str"),
        "not_allowed"
    );

    let audit = wait_for_audit_line_for_port(target_port, Duration::from_secs(1)).await;
    assert_eq!(audit["result"], "not_allowed");
    assert_eq!(audit["address"], "127.0.0.1");

    let _ = stop_tx.send(true);
    let _ = serve_handle.await;
}

#[tokio::test]
async fn test_name_with_one_allowed_and_one_disallowed_address() {
    let _logs = capture_logs().await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let target_port = listener.local_addr().expect("local addr").port();

    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count_clone = Arc::clone(&count);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            count_clone.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut buf = [0u8; 128];
            let _ = sock.read(&mut buf).await;
        }
    });

    let fake_resolver = Arc::new(move |host: String, _port: u16| -> relay::ResolveFuture {
        Box::pin(async move {
            if host == "two.example" {
                Ok(vec![
                    IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
                    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                ])
            } else {
                Ok(vec![])
            }
        })
    });

    let allow = AllowList::parse(&["127.0.0.0/8".into()], None).expect("allow parse");
    let relay = Relay::with_resolver(allow, None, fake_resolver);
    let (mut client, stop_tx, serve_handle) = setup_h2_client(relay).await;

    let req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("two.example:{}", target_port))
        .body(())
        .expect("build request");

    let (response_fut, mut send_stream) = client.send_request(req, false).expect("send request");
    let response = response_fut.await.expect("await response");

    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get(relay::ADDRESS_HEADER)
            .expect("address header")
            .to_str()
            .expect("header str"),
        "127.0.0.1"
    );

    // close client stream
    send_stream.reserve_capacity(0);
    send_stream
        .send_data(Bytes::new(), true)
        .expect("close send");

    let audit = wait_for_audit_line_for_port(target_port, Duration::from_secs(2)).await;
    assert_eq!(audit["result"], "ok");
    assert_eq!(audit["name"], "two.example");
    assert_eq!(audit["address"], "127.0.0.1");

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);

    let _ = stop_tx.send(true);
    let _ = serve_handle.await;
}

#[tokio::test]
async fn test_name_only_outside() {
    let _logs = capture_logs().await;

    let target_port = 55432;
    let fake_resolver = Arc::new(move |host: String, _port: u16| -> relay::ResolveFuture {
        Box::pin(async move {
            if host == "out.example" {
                Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1))])
            } else {
                Ok(vec![])
            }
        })
    });

    let allow = AllowList::parse(&["127.0.0.0/8".into()], None).expect("allow parse");
    let relay = Relay::with_resolver(allow, None, fake_resolver);
    let (mut client, stop_tx, serve_handle) = setup_h2_client(relay).await;

    let req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("out.example:{}", target_port))
        .body(())
        .expect("build request");

    let (response_fut, _) = client.send_request(req, false).expect("send request");
    let response = response_fut.await.expect("await response");

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .headers()
            .get(relay::REFUSAL_HEADER)
            .expect("refusal header")
            .to_str()
            .expect("header str"),
        "not_allowed"
    );

    let audit = wait_for_audit_line_for_port(target_port, Duration::from_secs(1)).await;
    assert_eq!(audit["result"], "not_allowed");
    assert_eq!(audit["name"], "out.example");
    assert!(audit.get("address").is_none());

    let _ = stop_tx.send(true);
    let _ = serve_handle.await;
}

#[tokio::test]
async fn test_name_with_no_answer() {
    let _logs = capture_logs().await;

    let target_port = 55433;
    let fake_resolver = Arc::new(move |_host: String, _port: u16| -> relay::ResolveFuture {
        Box::pin(async move { Ok(vec![]) })
    });

    let allow = AllowList::parse(&["127.0.0.0/8".into()], None).expect("allow parse");
    let relay = Relay::with_resolver(allow, None, fake_resolver);
    let (mut client, stop_tx, serve_handle) = setup_h2_client(relay).await;

    let req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("none.example:{}", target_port))
        .body(())
        .expect("build request");

    let (response_fut, _) = client.send_request(req, false).expect("send request");
    let response = response_fut.await.expect("await response");

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .headers()
            .get(relay::REFUSAL_HEADER)
            .expect("refusal header")
            .to_str()
            .expect("header str"),
        "resolve_failed"
    );

    let audit = wait_for_audit_line_for_port(target_port, Duration::from_secs(1)).await;
    assert_eq!(audit["result"], "resolve_failed");
    assert_eq!(audit["name"], "none.example");
    assert!(audit.get("address").is_none());

    let _ = stop_tx.send(true);
    let _ = serve_handle.await;
}

#[tokio::test]
async fn test_nothing_listening() {
    let _logs = capture_logs().await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let target_port = listener.local_addr().expect("local addr").port();
    drop(listener);

    let allow = AllowList::parse(&["127.0.0.0/8".into()], None).expect("allow parse");
    let relay = Relay::new(allow, None);
    let (mut client, stop_tx, serve_handle) = setup_h2_client(relay).await;

    let req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("127.0.0.1:{}", target_port))
        .body(())
        .expect("build request");

    let (response_fut, _) = client.send_request(req, false).expect("send request");
    let response = response_fut.await.expect("await response");

    assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
    assert_eq!(
        response
            .headers()
            .get(relay::REFUSAL_HEADER)
            .expect("refusal header")
            .to_str()
            .expect("header str"),
        "dial_failed"
    );

    let audit = wait_for_audit_line_for_port(target_port, Duration::from_secs(1)).await;
    assert_eq!(audit["result"], "dial_failed");
    assert_eq!(audit["address"], "127.0.0.1");

    let _ = stop_tx.send(true);
    let _ = serve_handle.await;
}

#[tokio::test]
async fn test_rate() {
    let _logs = capture_logs().await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let target_port = listener.local_addr().expect("local addr").port();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 128];
            let _ = sock.read(&mut buf).await;
        }
    });

    let allow = AllowList::parse(&["127.0.0.0/8".into()], None).expect("allow parse");
    let relay = Relay::new(allow, Some(2));
    let (mut client, stop_tx, serve_handle) = setup_h2_client(relay).await;

    // Ten at once under a cap of 2 per second: none is refused; they go out two per second.
    let sent_at = std::time::Instant::now();
    let mut futs = Vec::new();
    let mut send_streams = Vec::new();
    for _ in 0..10 {
        let req = Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!("127.0.0.1:{}", target_port))
            .body(())
            .expect("build request");
        let (fut, send_stream) = client.send_request(req, false).expect("send request");
        futs.push(fut);
        send_streams.push(send_stream);
    }

    let mut ok_count = 0;
    let mut rate_limited_count = 0;
    for fut in futs {
        let resp = fut.await.expect("await resp");
        if resp.status() == http::StatusCode::OK {
            ok_count += 1;
        } else if resp.status() == http::StatusCode::FORBIDDEN
            && resp
                .headers()
                .get(relay::REFUSAL_HEADER)
                .and_then(|v| v.to_str().ok())
                == Some("rate_limited")
        {
            rate_limited_count += 1;
        }
    }

    assert_eq!(ok_count, 10);
    assert_eq!(rate_limited_count, 0);
    // The last two slots open 4 s after the first two.
    assert!(sent_at.elapsed() >= Duration::from_millis(3_500));

    // Clean up streams
    for mut s in send_streams {
        s.send_reset(h2::Reason::NO_ERROR);
    }

    // Wait until 10 audit lines appear for this port
    let start = std::time::Instant::now();
    loop {
        let lines = get_audit_lines_for_port(target_port);
        if lines.len() >= 10 {
            assert_eq!(lines.len(), 10);
            let mut res_counts = HashMap::new();
            for l in &lines {
                let res = l["result"].as_str().expect("result str").to_string();
                *res_counts.entry(res).or_insert(0) += 1;
            }
            assert_eq!(res_counts.get("ok"), Some(&10));
            assert_eq!(res_counts.get("rate_limited"), None);
            let queued: Vec<u64> = lines
                .iter()
                .filter_map(|l| l["queued_ms"].as_u64())
                .collect();
            assert_eq!(queued.len(), 8);
            assert!(queued.iter().all(|&ms| (1..=10_000).contains(&ms)));
            break;
        }
        if start.elapsed() >= Duration::from_secs(2) {
            panic!("timed out waiting for 10 audit lines");
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let _ = stop_tx.send(true);
    let _ = serve_handle.await;
}

#[tokio::test]
async fn test_reset() {
    let _logs = capture_logs().await;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let target_port = listener.local_addr().expect("local addr").port();

    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 1024];
        let res = socket.read(&mut buf).await;
        // either 0 bytes (EOF) or an error
        let ended = match res {
            Ok(0) | Err(_) => true,
            Ok(_) => false,
        };
        let _ = eof_tx.send(ended);
    });

    let allow = AllowList::parse(&["127.0.0.0/8".into()], None).expect("allow parse");
    let relay = Relay::new(allow, None);
    let (mut client, stop_tx, serve_handle) = setup_h2_client(relay).await;

    let req = Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("127.0.0.1:{}", target_port))
        .body(())
        .expect("build request");

    let (response_fut, mut send_stream) = client.send_request(req, false).expect("send request");
    let response = response_fut.await.expect("await response");
    assert_eq!(response.status(), http::StatusCode::OK);

    send_stream.send_reset(h2::Reason::CANCEL);

    let ended = tokio::time::timeout(Duration::from_secs(2), eof_rx)
        .await
        .expect("timeout waiting for eof")
        .expect("rx recv");

    assert!(ended, "target socket must see EOF or error within 2s");

    let _ = stop_tx.send(true);
    let _ = serve_handle.await;
}

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use h2::client::SendRequest;
use hyper::body::Bytes;
use tokio::net::TcpListener;

use traceira_agent::allow::AllowList;
use traceira_agent::discover::{Discovery, ProbeState, Prober, ReverseLookup, tcp_prober};
use traceira_agent::relay::{REFUSAL_HEADER, Relay};
use traceira_agent::session;

static LOGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
static LOG_INIT: OnceLock<()> = OnceLock::new();

fn init_logs() {
    LOG_INIT.get_or_init(|| {
        traceira_agent::log::set_sink(Box::new(|line| {
            if let Ok(mut logs) = LOGS.lock() {
                logs.push(line.to_string());
            }
        }));
    });
}

fn audit_lines(order_id: &str) -> Vec<serde_json::Value> {
    let logs = LOGS.lock().expect("lock logs").clone();
    let mut matching = Vec::new();
    for line in logs {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&line)
            && val.get("event").and_then(|v| v.as_str()) == Some("discovery")
            && val.get("orderId").and_then(|v| v.as_str()) == Some(order_id)
        {
            matching.push(val);
        }
    }
    matching
}

async fn wait_audit(order_id: &str, timeout: Duration) -> Vec<serde_json::Value> {
    let start = std::time::Instant::now();
    loop {
        let lines = audit_lines(order_id);
        if !lines.is_empty() {
            return lines;
        }
        if start.elapsed() >= timeout {
            panic!("timed out waiting for audit line for orderId {}", order_id);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn start(
    discovery: Discovery,
) -> (
    h2::client::SendRequest<Bytes>,
    tokio::sync::watch::Sender<bool>,
) {
    let (server_side, client_side) = tokio::io::duplex(1 << 20);
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let relay = Arc::new(Relay::new(
        AllowList::parse(&["127.0.0.1/32".to_string()], None).expect("allow parse"),
        None,
    ));
    tokio::spawn(session::serve(
        server_side,
        stop_rx,
        relay,
        Arc::new(discovery),
    ));
    let (client, h2_conn) = h2::client::handshake(client_side)
        .await
        .expect("h2 handshake");
    tokio::spawn(h2_conn);
    (client, stop_tx)
}

fn order(id: &str, ranges: &[&str], ports: &[u16], rate: f64, concurrency: u32) -> String {
    serde_json::json!({
        "orderId": id,
        "ranges": ranges,
        "ports": ports,
        "ratePerSecond": rate,
        "concurrency": concurrency,
        "deadline": "2100-01-01T00:00:00Z"
    })
    .to_string()
}

async fn post(
    client: &mut SendRequest<Bytes>,
    body: String,
) -> (http::StatusCode, http::HeaderMap, Vec<serde_json::Value>) {
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri("http://agent.example/v1/discover")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(())
        .expect("build request");

    let (response_fut, mut send_stream) = client.send_request(req, false).expect("send request");
    send_stream.reserve_capacity(body.len());
    send_stream
        .send_data(Bytes::from(body), true)
        .expect("send data");

    let (response, mut recv_stream) = response_fut.await.expect("await response").into_parts();

    let mut body_bytes = Vec::new();
    while let Some(chunk) = recv_stream.data().await {
        let chunk = chunk.expect("read chunk");
        recv_stream
            .flow_control()
            .release_capacity(chunk.len())
            .expect("release capacity");
        body_bytes.extend_from_slice(&chunk);
    }

    let body_str = String::from_utf8(body_bytes).expect("valid utf8");
    let mut lines = Vec::new();
    for line in body_str.split('\n') {
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            let val = serde_json::from_str::<serde_json::Value>(trimmed).expect("parse json line");
            lines.push(val);
        }
    }

    (response.status, response.headers, lines)
}

fn recording_prober(
    state: ProbeState,
) -> (Prober, Arc<std::sync::Mutex<Vec<tokio::time::Instant>>>) {
    let starts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let starts_clone = Arc::clone(&starts);
    let prober: Prober = Arc::new(move |_addr| {
        let now = tokio::time::Instant::now();
        starts_clone.lock().expect("lock starts").push(now);
        Box::pin(std::future::ready(state))
    });
    (prober, starts)
}

fn no_names() -> ReverseLookup {
    Arc::new(|_ip| Box::pin(std::future::ready(None)))
}

fn max_in_any_second(starts: &[tokio::time::Instant]) -> usize {
    if starts.is_empty() {
        return 0;
    }
    let mut sorted = starts.to_vec();
    sorted.sort();
    let mut max_count = 0;
    for i in 0..sorted.len() {
        let window_end = sorted[i] + Duration::from_secs(1);
        let count = sorted[i..].iter().take_while(|&&t| t < window_end).count();
        if count > max_count {
            max_count = count;
        }
    }
    max_count
}

#[tokio::test]
async fn open_and_closed_on_loopback() {
    init_logs();

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind listener");
    let open_port = listener.local_addr().expect("local addr").port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            drop(socket);
        }
    });

    let l1 = TcpListener::bind("127.0.0.1:0").await.expect("bind l1");
    let closed1 = l1.local_addr().expect("local addr").port();
    drop(l1);

    let l2 = TcpListener::bind("127.0.0.1:0").await.expect("bind l2");
    let closed2 = l2.local_addr().expect("local addr").port();
    drop(l2);

    let allow = AllowList::parse(&["127.0.0.0/8".to_string()], None).expect("allow parse");
    let discovery =
        Discovery::with_parts(allow, None, tcp_prober(Duration::from_secs(5)), no_names());
    let (mut client, _stop_tx) = start(discovery).await;

    let body = order(
        "loop-1",
        &["127.0.0.0/30"],
        &[open_port, closed1, closed2],
        1000.0,
        16,
    );
    let (status, headers, lines) = post(&mut client, body).await;

    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(
        headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/x-ndjson")
    );

    let has_open = lines.iter().any(|l| {
        l.get("host").and_then(|v| v.as_str()) == Some("127.0.0.1")
            && l.get("port").and_then(|v| v.as_u64()) == Some(open_port as u64)
            && l.get("state").and_then(|v| v.as_str()) == Some("open")
    });
    assert!(has_open, "expected open result for 127.0.0.1:{open_port}");

    let has_closed = lines.iter().any(|l| {
        l.get("host").and_then(|v| v.as_str()) == Some("127.0.0.1")
            && l.get("port").and_then(|v| v.as_u64()) == Some(closed1 as u64)
            && l.get("state").and_then(|v| v.as_str()) == Some("closed")
    });
    assert!(has_closed, "expected closed result for 127.0.0.1:{closed1}");

    let last = lines.last().expect("lines should not be empty");
    let summary = last.get("summary").expect("summary field");
    assert_eq!(
        summary.get("orderId").and_then(|v| v.as_str()),
        Some("loop-1")
    );
    assert_eq!(summary.get("result").and_then(|v| v.as_str()), Some("done"));
    assert_eq!(summary.get("probes").and_then(|v| v.as_u64()), Some(12));

    let audits = wait_audit("loop-1", Duration::from_secs(2)).await;
    assert_eq!(audits.len(), 1);
    assert_eq!(
        audits[0].get("result").and_then(|v| v.as_str()),
        Some("done")
    );
    assert_eq!(audits[0].get("probes").and_then(|v| v.as_u64()), Some(12));
}

#[tokio::test]
async fn range_outside_allow_list_is_refused_whole() {
    init_logs();

    let (prober1, starts1) = recording_prober(ProbeState::Open);
    let allow1 = AllowList::parse(&["127.0.0.1/32".to_string()], None).expect("allow parse");
    let discovery1 = Discovery::with_parts(allow1, None, prober1, no_names());
    let (mut client1, _stop_tx1) = start(discovery1).await;

    let body1 = order("out-1", &["127.0.0.0/30"], &[80], 1000.0, 16);
    let (status1, headers1, lines1) = post(&mut client1, body1).await;

    assert_eq!(status1, http::StatusCode::FORBIDDEN);
    assert_eq!(
        headers1.get(REFUSAL_HEADER).and_then(|v| v.to_str().ok()),
        Some("not_allowed")
    );
    assert!(lines1.is_empty());
    assert!(starts1.lock().expect("lock starts").is_empty());

    let audits1 = wait_audit("out-1", Duration::from_secs(2)).await;
    assert_eq!(audits1.len(), 1);
    assert_eq!(
        audits1[0].get("result").and_then(|v| v.as_str()),
        Some("not_allowed")
    );

    let (prober2, starts2) = recording_prober(ProbeState::Open);
    let allow2 = AllowList::parse(&["127.0.0.0/8".to_string()], Some(&["1-10".to_string()]))
        .expect("allow parse");
    let discovery2 = Discovery::with_parts(allow2, None, prober2, no_names());
    let (mut client2, _stop_tx2) = start(discovery2).await;

    let body2 = order("out-2", &["127.0.0.1/32"], &[22], 1000.0, 16);
    let (status2, headers2, lines2) = post(&mut client2, body2).await;

    assert_eq!(status2, http::StatusCode::FORBIDDEN);
    assert_eq!(
        headers2.get(REFUSAL_HEADER).and_then(|v| v.to_str().ok()),
        Some("not_allowed")
    );
    assert!(lines2.is_empty());
    assert!(starts2.lock().expect("lock starts").is_empty());

    let audits2 = wait_audit("out-2", Duration::from_secs(2)).await;
    assert_eq!(audits2.len(), 1);
    assert_eq!(
        audits2[0].get("result").and_then(|v| v.as_str()),
        Some("not_allowed")
    );
}

#[tokio::test]
async fn malformed_order_is_400() {
    init_logs();

    let (prober, _) = recording_prober(ProbeState::Open);
    let allow = AllowList::parse(&["127.0.0.0/8".to_string()], None).expect("allow parse");
    let discovery = Discovery::with_parts(allow, None, prober, no_names());
    let (mut client, _stop_tx) = start(discovery).await;

    let (status, headers, lines) = post(&mut client, "{}".to_string()).await;

    assert_eq!(status, http::StatusCode::BAD_REQUEST);
    assert_eq!(
        headers.get(REFUSAL_HEADER).and_then(|v| v.to_str().ok()),
        Some("bad_order")
    );
    assert!(lines.is_empty());
}

#[tokio::test(start_paused = true)]
async fn rate_four_per_second() {
    init_logs();

    let allow = AllowList::parse(&["10.0.0.0/8".to_string()], None).expect("allow parse");
    let (prober, starts) = recording_prober(ProbeState::Filtered);
    let discovery = Discovery::with_parts(allow, None, prober, no_names());
    let (mut client, _stop_tx) = start(discovery).await;

    let body = order("rate-4", &["10.0.0.0/28"], &[80], 4.0, 8);
    let (status, _headers, lines) = post(&mut client, body).await;

    assert_eq!(status, http::StatusCode::OK);

    let recorded = starts.lock().expect("lock starts").clone();
    assert_eq!(recorded.len(), 16);
    assert!(max_in_any_second(&recorded) <= 4);

    let first = recorded.first().expect("first start");
    let last = recorded.last().expect("last start");
    assert!(*last - *first >= Duration::from_millis(3750));

    let last_line = lines.last().expect("last line");
    let summary = last_line.get("summary").expect("summary");
    assert_eq!(summary.get("probes").and_then(|v| v.as_u64()), Some(16));
    assert_eq!(
        summary.get("silentHosts").and_then(|v| v.as_u64()),
        Some(16)
    );
}

#[tokio::test(start_paused = true)]
async fn customer_rate_below_order_rate() {
    init_logs();

    let allow = AllowList::parse(&["10.0.0.0/8".to_string()], None).expect("allow parse");
    let (prober, starts) = recording_prober(ProbeState::Filtered);
    let discovery = Discovery::with_parts(allow, Some(2), prober, no_names());
    let (mut client, _stop_tx) = start(discovery).await;

    let body = order("rate-2", &["10.0.0.0/29"], &[80], 4.0, 8);
    let (status, _headers, _lines) = post(&mut client, body).await;

    assert_eq!(status, http::StatusCode::OK);

    let recorded = starts.lock().expect("lock starts").clone();
    assert_eq!(recorded.len(), 8);
    assert!(max_in_any_second(&recorded) <= 2);

    let first = recorded.first().expect("first start");
    let last = recorded.last().expect("last start");
    let diff = *last - *first;
    assert!(diff >= Duration::from_millis(3500) && diff <= Duration::from_millis(3600));
}

#[tokio::test(start_paused = true)]
async fn two_orders_share_one_rate() {
    init_logs();

    let allow = AllowList::parse(&["10.0.0.0/8".to_string()], None).expect("allow parse");
    let (prober, starts) = recording_prober(ProbeState::Filtered);
    let discovery = Discovery::with_parts(allow, None, prober, no_names());
    let (client, _stop_tx) = start(discovery).await;

    let mut client_a = client.clone();
    let mut client_b = client;

    let body_a = order("pair-a", &["10.0.0.0/29"], &[80], 4.0, 8);
    let body_b = order("pair-b", &["10.1.0.0/29"], &[80], 4.0, 8);

    let ((status_a, _, _), (status_b, _, _)) =
        tokio::join!(post(&mut client_a, body_a), post(&mut client_b, body_b),);

    assert_eq!(status_a, http::StatusCode::OK);
    assert_eq!(status_b, http::StatusCode::OK);

    let recorded = starts.lock().expect("lock starts").clone();
    assert_eq!(recorded.len(), 16);
    assert!(max_in_any_second(&recorded) <= 4);

    let first = recorded.first().expect("first start");
    let last = recorded.last().expect("last start");
    assert!(*last - *first >= Duration::from_millis(3750));

    let audits_a = wait_audit("pair-a", Duration::from_secs(2)).await;
    assert_eq!(audits_a.len(), 1);

    let audits_b = wait_audit("pair-b", Duration::from_secs(2)).await;
    assert_eq!(audits_b.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reset_stops_probing_within_one_second() {
    init_logs();

    let starts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let starts_clone = Arc::clone(&starts);
    let prober: Prober = Arc::new(move |_addr| {
        let now = std::time::Instant::now();
        starts_clone.lock().expect("lock starts").push(now);
        Box::pin(std::future::ready(ProbeState::Open))
    });

    let allow = AllowList::parse(&["10.0.0.0/8".to_string()], None).expect("allow parse");
    let discovery = Discovery::with_parts(allow, None, prober, no_names());
    let (mut client, _stop_tx) = start(discovery).await;

    let body = order("reset-1", &["10.0.0.0/16"], &[80], 50.0, 8);

    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri("http://agent.example/v1/discover")
        .header(http::header::CONTENT_TYPE, "application/json")
        .body(())
        .expect("build request");

    let (response_fut, mut send_stream) = client.send_request(req, false).expect("send request");
    send_stream.reserve_capacity(body.len());
    send_stream
        .send_data(Bytes::from(body), true)
        .expect("send data");

    let (response, mut recv_stream) = response_fut.await.expect("await response").into_parts();
    assert_eq!(response.status, http::StatusCode::OK);

    let mut line_count = 0;
    while let Some(chunk) = recv_stream.data().await {
        let chunk = chunk.expect("read chunk");
        recv_stream
            .flow_control()
            .release_capacity(chunk.len())
            .expect("release capacity");
        line_count += chunk.iter().filter(|&&b| b == b'\n').count();
        if line_count >= 5 {
            break;
        }
    }
    assert!(line_count >= 5, "expected at least 5 lines before reset");

    send_stream.send_reset(h2::Reason::CANCEL);
    let reset_at = std::time::Instant::now();
    drop(recv_stream);

    tokio::time::sleep(Duration::from_secs(2)).await;

    let recorded = starts.lock().expect("lock starts").clone();
    assert!(!recorded.is_empty(), "expected some probes to have started");
    for &start_time in &recorded {
        assert!(
            start_time <= reset_at + Duration::from_secs(1),
            "probe started at {:?} which is later than reset_at + 1s ({:?})",
            start_time,
            reset_at + Duration::from_secs(1)
        );
    }

    let audits = wait_audit("reset-1", Duration::from_secs(2)).await;
    assert_eq!(audits.len(), 1);
    assert_eq!(
        audits[0].get("result").and_then(|v| v.as_str()),
        Some("cancelled")
    );
}

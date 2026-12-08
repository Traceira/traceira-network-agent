use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;

use traceira_agent::allow::AllowList;
use traceira_agent::config::Config;
use traceira_agent::discover::Discovery;
use traceira_agent::link::{self, LinkError};
use traceira_agent::log;
use traceira_agent::relay::{self, Relay};
use traceira_agent::session;

const TEST_TOKEN: &str = "tok-SECRET-123";
const TEST_AGENT_ID: &str = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";

static LOG_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
static INIT_LOG_SINK: OnceLock<()> = OnceLock::new();

fn init_log_sink() {
    INIT_LOG_SINK.get_or_init(|| {
        log::set_sink(Box::new(|line: &str| {
            if let Ok(mut lines) = LOG_LINES.lock() {
                lines.push(line.to_string());
            }
        }));
    });
}

fn captured_logs() -> Vec<String> {
    match LOG_LINES.lock() {
        Ok(lines) => lines.clone(),
        Err(e) => e.into_inner().clone(),
    }
}

fn make_test_config(port: u16, proxy: Option<String>) -> Config {
    let allow = AllowList::parse(&["127.0.0.0/8".to_string()], None).expect("parse allow list");
    Config {
        gateway: format!("127.0.0.1:{port}"),
        agent_id: TEST_AGENT_ID.to_string(),
        token: TEST_TOKEN.to_string(),
        allow,
        proxy,
        max_rate_per_second: None,
    }
}

fn test_relay() -> Arc<relay::Relay> {
    Arc::new(Relay::new(
        AllowList::parse(&["127.0.0.1/32".to_string()], None).expect("allow"),
        None,
    ))
}

fn test_discovery() -> Arc<Discovery> {
    Arc::new(Discovery::new(
        AllowList::parse(&["127.0.0.1/32".to_string()], None).expect("allow"),
        None,
    ))
}

fn ca_params(name: &str) -> CertificateParams {
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params
}

fn make_ca(name: &str) -> (Certificate, KeyPair) {
    let key = KeyPair::generate().expect("generate CA key");
    let params = ca_params(name);
    let cert = params.self_signed(&key).expect("self-sign CA cert");
    (cert, key)
}

fn extract_common_name(cert_der: &[u8]) -> Option<String> {
    let oid = [0x06, 0x03, 0x55, 0x04, 0x03];
    let pos = cert_der.windows(oid.len()).position(|w| w == oid)?;
    let after_oid = &cert_der[pos + oid.len()..];
    if after_oid.len() < 2 {
        return None;
    }
    let (len, offset) = if after_oid[1] & 0x80 == 0 {
        (after_oid[1] as usize, 2)
    } else {
        let num_bytes = (after_oid[1] & 0x7F) as usize;
        if after_oid.len() < 2 + num_bytes {
            return None;
        }
        let mut l = 0usize;
        for i in 0..num_bytes {
            l = (l << 8) | (after_oid[2 + i] as usize);
        }
        (l, 2 + num_bytes)
    };
    if after_oid.len() < offset + len {
        return None;
    }
    String::from_utf8(after_oid[offset..offset + len].to_vec()).ok()
}

fn server_tls(ca: &(Certificate, KeyPair)) -> Arc<rustls::ServerConfig> {
    let (ca_cert, ca_key) = ca;
    let name = extract_common_name(ca_cert.der()).unwrap_or_else(|| "Test CA".to_string());
    let ca_p = ca_params(&name);
    let issuer = rcgen::Issuer::from_params(&ca_p, ca_key);

    let leaf_key = KeyPair::generate().expect("generate leaf key");
    let mut leaf_params =
        CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .expect("leaf params");
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf cert");

    let server_config =
        rustls::ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(leaf_key.serialized_der().to_vec())
                    .into(),
            )
            .expect("server TLS config");
    Arc::new(server_config)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Accept,
    Refuse,
    AcceptThenDrop,
}

async fn run_h2_client(
    tls_stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    status_tx: tokio::sync::mpsc::UnboundedSender<u16>,
) {
    let (client, h2) = match h2::client::handshake(tls_stream).await {
        Ok(h) => h,
        Err(_) => return,
    };
    let h2_task = tokio::spawn(async move {
        let _ = h2.await;
    });

    let mut send_request = match client.ready().await {
        Ok(sr) => sr,
        Err(_) => return,
    };

    let request = match http::Request::builder()
        .method("GET")
        .uri("http://agent.example/probe")
        .body(())
    {
        Ok(req) => req,
        Err(_) => return,
    };

    let (response, _) = match send_request.send_request(request, true) {
        Ok(res) => res,
        Err(_) => return,
    };

    if let Ok(resp) = response.await {
        let _ = status_tx.send(resp.status().as_u16());
    }

    let _ = h2_task.await;
}

async fn fake_gateway(
    tls: Arc<rustls::ServerConfig>,
    mode: Mode,
) -> (
    u16,
    tokio::sync::mpsc::UnboundedReceiver<String>,
    tokio::sync::mpsc::UnboundedReceiver<u16>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake gateway");
    let port = listener.local_addr().expect("local addr").port();
    let (greet_tx, greet_rx) = tokio::sync::mpsc::unbounded_channel();
    let (status_tx, status_rx) = tokio::sync::mpsc::unbounded_channel();
    let conn_count = Arc::new(AtomicUsize::new(0));

    let acceptor = TlsAcceptor::from(tls);

    tokio::spawn(async move {
        loop {
            let (tcp_stream, _) = match listener.accept().await {
                Ok(c) => c,
                Err(_) => break,
            };
            let acceptor = acceptor.clone();
            let greet_tx = greet_tx.clone();
            let status_tx = status_tx.clone();
            let conn_count = conn_count.clone();

            tokio::spawn(async move {
                let conn_idx = conn_count.fetch_add(1, Ordering::SeqCst);
                let mut tls_stream = match acceptor.accept(tcp_stream).await {
                    Ok(s) => s,
                    Err(_) => return,
                };

                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    if buf.len() >= 512 {
                        return;
                    }
                    match tls_stream.read(&mut byte).await {
                        Ok(1) => {
                            if byte[0] == b'\n' {
                                break;
                            }
                            buf.push(byte[0]);
                        }
                        _ => return,
                    }
                }
                if buf.ends_with(b"\r") {
                    buf.pop();
                }
                let line = String::from_utf8_lossy(&buf).to_string();
                let _ = greet_tx.send(line);

                match mode {
                    Mode::Accept => {
                        if tls_stream.write_all(b"OK\n").await.is_err() {
                            return;
                        }
                        if tls_stream.flush().await.is_err() {
                            return;
                        }
                        run_h2_client(tls_stream, status_tx).await;
                    }
                    Mode::Refuse => {
                        let _ = tls_stream.write_all(b"REFUSED invalid_token\n").await;
                        let _ = tls_stream.flush().await;
                        let _ = tls_stream.shutdown().await;
                    }
                    Mode::AcceptThenDrop => {
                        if tls_stream.write_all(b"OK\n").await.is_err() {
                            return;
                        }
                        if tls_stream.flush().await.is_err() {
                            return;
                        }
                        if conn_idx == 0 {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            let _ = tls_stream.shutdown().await;
                            drop(tls_stream);
                        } else {
                            run_h2_client(tls_stream, status_tx).await;
                        }
                    }
                }
            });
        }
    });

    (port, greet_rx, status_rx)
}

async fn fake_proxy(refuse: bool) -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake proxy");
    let port = listener.local_addr().expect("proxy local addr").port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();

    tokio::spawn(async move {
        loop {
            let (mut client, _) = match listener.accept().await {
                Ok(c) => c,
                Err(_) => break,
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    if buf.len() >= 8192 {
                        return;
                    }
                    match client.read(&mut byte).await {
                        Ok(1) => buf.push(byte[0]),
                        _ => return,
                    }
                }

                let pos = buf
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .unwrap_or(buf.len());
                let first_line = String::from_utf8_lossy(&buf[..pos]).to_string();
                let _ = tx.send(first_line.clone());

                if refuse {
                    let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
                    let _ = client.flush().await;
                    return;
                }

                let parts: Vec<&str> = first_line.split_whitespace().collect();
                if parts.len() < 2 {
                    return;
                }
                let target = parts[1];
                let mut target_stream = match tokio::net::TcpStream::connect(target).await {
                    Ok(s) => s,
                    Err(_) => return,
                };

                if client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                if client.flush().await.is_err() {
                    return;
                }

                let _ = tokio::io::copy_bidirectional(&mut client, &mut target_stream).await;
            });
        }
    });

    (port, rx)
}

#[tokio::test(flavor = "multi_thread")]
async fn greeting_accepted() {
    init_log_sink();
    let ca = make_ca("test_ca");
    let server_tls = server_tls(&ca);
    let (port, mut greetings, mut statuses) = fake_gateway(server_tls, Mode::Accept).await;
    let roots = link::roots_from_pem(ca.0.pem().as_bytes()).expect("roots_from_pem");
    let client_tls = link::client_config(roots);
    let cfg = make_test_config(port, None);

    let stream = link::open(&cfg, client_tls).await.expect("link::open");
    let greeting = greetings.recv().await.expect("recv greeting");
    assert_eq!(
        greeting,
        format!("{} {} {}", link::GREETING_PREFIX, TEST_AGENT_ID, TEST_TOKEN)
    );

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let serve_handle = tokio::spawn(async move {
        let _ = session::serve(stream, stop_rx, test_relay(), test_discovery()).await;
    });

    let status = tokio::time::timeout(Duration::from_secs(5), statuses.recv())
        .await
        .expect("status timeout within 5s")
        .expect("status recv");
    assert_eq!(status, 404);

    let _ = stop_tx.send(true);
    let _ = serve_handle.await;
}

#[tokio::test(flavor = "multi_thread")]
async fn greeting_refused() {
    init_log_sink();
    let ca = make_ca("test_ca");
    let server_tls = server_tls(&ca);
    let (port, _greetings, _statuses) = fake_gateway(server_tls, Mode::Refuse).await;
    let roots = link::roots_from_pem(ca.0.pem().as_bytes()).expect("roots_from_pem");
    let client_tls = link::client_config(roots);
    let cfg = make_test_config(port, None);

    let err = link::open(&cfg, client_tls.clone())
        .await
        .expect_err("open should fail");
    assert_eq!(err.stage(), "refused");
    match err {
        LinkError::Refused(ref r) => assert_eq!(r, "invalid_token"),
        other => panic!("expected LinkError::Refused, got {other:?}"),
    }

    let check_err = link::check(&cfg, client_tls)
        .await
        .expect_err("check should fail");
    assert_eq!(check_err.stage(), "refused");
    match check_err {
        LinkError::Refused(ref r) => assert_eq!(r, "invalid_token"),
        other => panic!("expected LinkError::Refused, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_authority() {
    init_log_sink();
    let ca_trusted = make_ca("ca_trusted");
    let ca_untrusted = make_ca("ca_untrusted");

    let server_tls = server_tls(&ca_untrusted);
    let (port, mut greetings, _statuses) = fake_gateway(server_tls, Mode::Accept).await;
    let roots = link::roots_from_pem(ca_trusted.0.pem().as_bytes()).expect("roots_from_pem");
    let client_tls = link::client_config(roots);
    let cfg = make_test_config(port, None);

    let err = link::open(&cfg, client_tls)
        .await
        .expect_err("open should fail with TLS error");
    assert_eq!(err.stage(), "tls");

    let no_greet = tokio::time::timeout(Duration::from_millis(500), greetings.recv()).await;
    assert!(no_greet.is_err(), "expected no greeting within 500ms");
}

#[tokio::test(flavor = "multi_thread")]
async fn check_ok() {
    init_log_sink();
    let ca = make_ca("test_ca");
    let server_tls = server_tls(&ca);
    let (port, _greetings, _statuses) = fake_gateway(server_tls, Mode::Accept).await;
    let roots = link::roots_from_pem(ca.0.pem().as_bytes()).expect("roots_from_pem");
    let client_tls = link::client_config(roots);
    let cfg = make_test_config(port, None);

    let res = link::check(&cfg, client_tls).await;
    assert_eq!(res, Ok(()));
}

#[tokio::test(flavor = "multi_thread")]
async fn via_proxy() {
    init_log_sink();
    let ca = make_ca("test_ca");
    let server_tls = server_tls(&ca);
    let (gw_port, mut greetings, _statuses) = fake_gateway(server_tls, Mode::Accept).await;
    let (proxy_port, mut proxy_lines) = fake_proxy(false).await;

    let roots = link::roots_from_pem(ca.0.pem().as_bytes()).expect("roots_from_pem");
    let client_tls = link::client_config(roots);
    let cfg = make_test_config(gw_port, Some(format!("127.0.0.1:{proxy_port}")));

    let stream = link::open(&cfg, client_tls)
        .await
        .expect("link::open via proxy");
    drop(stream);

    let proxy_line = proxy_lines.recv().await.expect("proxy line");
    assert_eq!(proxy_line, format!("CONNECT 127.0.0.1:{gw_port} HTTP/1.1"));

    let greeting = greetings.recv().await.expect("gateway greeting");
    assert_eq!(
        greeting,
        format!("{} {} {}", link::GREETING_PREFIX, TEST_AGENT_ID, TEST_TOKEN)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_refuses() {
    init_log_sink();
    let ca = make_ca("test_ca");
    let (proxy_port, _lines) = fake_proxy(true).await;

    let roots = link::roots_from_pem(ca.0.pem().as_bytes()).expect("roots_from_pem");
    let client_tls = link::client_config(roots);
    let cfg = make_test_config(12345, Some(format!("127.0.0.1:{proxy_port}")));

    let err = link::open(&cfg, client_tls)
        .await
        .expect_err("open should fail");
    assert_eq!(err.stage(), "proxy");
}

#[tokio::test(flavor = "multi_thread")]
async fn reconnect_after_drop() {
    init_log_sink();
    let ca = make_ca("test_ca");
    let server_tls = server_tls(&ca);
    let (port, mut greetings, _statuses) = fake_gateway(server_tls, Mode::AcceptThenDrop).await;
    let roots = link::roots_from_pem(ca.0.pem().as_bytes()).expect("roots_from_pem");
    let client_tls = link::client_config(roots);
    let cfg = Arc::new(make_test_config(port, None));

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let run_handle = tokio::spawn(async move {
        let relay = test_relay();
        let discovery = test_discovery();
        link::run(
            cfg,
            client_tls,
            move |stream, stop| session::serve(stream, stop, relay.clone(), discovery.clone()),
            stop_rx,
        )
        .await;
    });

    let g1 = greetings.recv().await.expect("first greeting");
    assert_eq!(
        g1,
        format!("{} {} {}", link::GREETING_PREFIX, TEST_AGENT_ID, TEST_TOKEN)
    );

    let g2 = tokio::time::timeout(Duration::from_secs(4), greetings.recv())
        .await
        .expect("second greeting within 4s")
        .expect("second greeting");
    assert_eq!(
        g2,
        format!("{} {} {}", link::GREETING_PREFIX, TEST_AGENT_ID, TEST_TOKEN)
    );

    let _ = stop_tx.send(true);
    let run_res = tokio::time::timeout(Duration::from_secs(7), run_handle).await;
    assert!(run_res.is_ok(), "link::run did not return within 7s");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_token_in_logs() {
    init_log_sink();
    let ca_trusted = make_ca("ca_trusted");
    let ca_untrusted = make_ca("ca_untrusted");
    let roots = link::roots_from_pem(ca_trusted.0.pem().as_bytes()).expect("roots_from_pem");
    let client_tls = link::client_config(roots);

    let (port_refuse, _g1, _s1) = fake_gateway(server_tls(&ca_trusted), Mode::Refuse).await;
    let cfg_refuse = make_test_config(port_refuse, None);
    let _ = link::open(&cfg_refuse, client_tls.clone()).await;

    let (port_untrusted, _g2, _s2) = fake_gateway(server_tls(&ca_untrusted), Mode::Accept).await;
    let cfg_untrusted = make_test_config(port_untrusted, None);
    let _ = link::open(&cfg_untrusted, client_tls.clone()).await;

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let run_cfg = Arc::new(make_test_config(port_refuse, None));
    let run_tls = client_tls.clone();
    let run_handle = tokio::spawn(async move {
        let relay = test_relay();
        let discovery = test_discovery();
        link::run(
            run_cfg,
            run_tls,
            move |stream, stop| session::serve(stream, stop, relay.clone(), discovery.clone()),
            stop_rx,
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let _ = stop_tx.send(true);
    let _ = run_handle.await;

    let lines = captured_logs();
    assert!(
        lines.iter().any(|line| line.contains("link_failed")),
        "expected at least one link_failed log line"
    );
    for line in &lines {
        assert!(
            !line.contains(TEST_TOKEN),
            "log line contained token: {line}"
        );
    }
}

#[ignore]
#[tokio::test(flavor = "multi_thread")]
async fn holds_link_ten_minutes() {
    init_log_sink();
    let ca = make_ca("test_ca");
    let server_tls = server_tls(&ca);
    let (port, mut greetings, _statuses) = fake_gateway(server_tls, Mode::Accept).await;
    let roots = link::roots_from_pem(ca.0.pem().as_bytes()).expect("roots_from_pem");
    let client_tls = link::client_config(roots);
    let cfg = Arc::new(make_test_config(port, None));

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let run_handle = tokio::spawn(async move {
        let relay = test_relay();
        let discovery = test_discovery();
        link::run(
            cfg,
            client_tls,
            move |stream, stop| session::serve(stream, stop, relay.clone(), discovery.clone()),
            stop_rx,
        )
        .await;
    });

    let g = greetings.recv().await.expect("first greeting");
    assert_eq!(
        g,
        format!("{} {} {}", link::GREETING_PREFIX, TEST_AGENT_ID, TEST_TOKEN)
    );

    tokio::time::sleep(Duration::from_secs(600)).await;

    assert!(
        greetings.try_recv().is_err(),
        "unexpected greeting/reconnect"
    );

    let _ = stop_tx.send(true);
    let _ = run_handle.await;
}

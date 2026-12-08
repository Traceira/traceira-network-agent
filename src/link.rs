use std::collections::hash_map::RandomState;
use std::fmt;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::Config;
use crate::log::emit;

pub const GREETING_PREFIX: &str = "TRACEIRA-AGENT/1";
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    Dial(String),
    Proxy(String),
    Tls(String),
    Greeting(String),
    Refused(String),
}

impl LinkError {
    pub fn stage(&self) -> &'static str {
        match self {
            Self::Dial(_) => "dial",
            Self::Proxy(_) => "proxy",
            Self::Tls(_) => "tls",
            Self::Greeting(_) => "greeting",
            Self::Refused(_) => "refused",
        }
    }
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dial(msg) | Self::Proxy(msg) | Self::Tls(msg) | Self::Greeting(msg) => {
                write!(f, "{msg}")
            }
            Self::Refused(reason) => write!(f, "refused by the gateway: {reason}"),
        }
    }
}

impl std::error::Error for LinkError {}

pub fn roots_from_pem(pem: &[u8]) -> Result<rustls::RootCertStore, String> {
    let mut store = rustls::RootCertStore::empty();
    let mut count = 0;
    for cert_res in CertificateDer::pem_slice_iter(pem) {
        let cert = cert_res.map_err(|e| format!("cannot parse certificate: {e}"))?;
        store
            .add(cert)
            .map_err(|e| format!("cannot add certificate to root store: {e}"))?;
        count += 1;
    }
    if count == 0 {
        return Err("no certificates found in PEM".to_string());
    }
    Ok(store)
}

pub fn builtin_roots() -> Result<rustls::RootCertStore, String> {
    roots_from_pem(include_bytes!("ca.pem"))
}

pub fn client_config(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    let config = rustls::ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

pub async fn dial(gateway: &str, proxy: Option<&str>) -> Result<tokio::net::TcpStream, LinkError> {
    match proxy {
        None => {
            let connect_fut = TcpStream::connect(gateway);
            match tokio::time::timeout(CONNECT_TIMEOUT, connect_fut).await {
                Ok(Ok(stream)) => Ok(stream),
                Ok(Err(e)) => Err(LinkError::Dial(format!("cannot connect to {gateway}: {e}"))),
                Err(_) => Err(LinkError::Dial(format!(
                    "cannot connect to {gateway}: timed out"
                ))),
            }
        }
        Some(proxy_addr) => {
            let connect_fut = TcpStream::connect(proxy_addr);
            let mut stream = match tokio::time::timeout(CONNECT_TIMEOUT, connect_fut).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    return Err(LinkError::Proxy(format!(
                        "cannot connect to proxy {proxy_addr}: {e}"
                    )));
                }
                Err(_) => {
                    return Err(LinkError::Proxy(format!(
                        "cannot connect to proxy {proxy_addr}: timed out"
                    )));
                }
            };

            let req = format!("CONNECT {gateway} HTTP/1.1\r\nHost: {gateway}\r\n\r\n");
            let read_proxy_response = async {
                stream
                    .write_all(req.as_bytes())
                    .await
                    .map_err(|e| LinkError::Proxy(format!("write error: {e}")))?;
                stream
                    .flush()
                    .await
                    .map_err(|e| LinkError::Proxy(format!("flush error: {e}")))?;

                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    if buf.len() >= 8192 {
                        return Err(LinkError::Proxy("response too long".to_string()));
                    }
                    let n = stream
                        .read(&mut byte)
                        .await
                        .map_err(|e| LinkError::Proxy(format!("proxy read error: {e}")))?;
                    if n == 0 {
                        return Err(LinkError::Proxy("connection closed by proxy".to_string()));
                    }
                    buf.push(byte[0]);
                }

                let pos = buf
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .unwrap_or(buf.len());
                let first_line = String::from_utf8_lossy(&buf[..pos]);
                if first_line.starts_with("HTTP/1.1 200") || first_line.starts_with("HTTP/1.0 200")
                {
                    Ok(stream)
                } else {
                    Err(LinkError::Proxy(format!(
                        "proxy refused CONNECT: {first_line}"
                    )))
                }
            };

            match tokio::time::timeout(CONNECT_TIMEOUT, read_proxy_response).await {
                Ok(res) => res,
                Err(_) => Err(LinkError::Proxy("timed out".to_string())),
            }
        }
    }
}

fn sanitize_reason(input: &str) -> String {
    let mut sanitized = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-' {
            sanitized.push(b as char);
            if sanitized.len() == 64 {
                break;
            }
        }
    }
    if sanitized.is_empty() {
        "unspecified".to_string()
    } else {
        sanitized
    }
}

pub async fn open(
    cfg: &Config,
    tls: Arc<rustls::ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, LinkError> {
    let stream = dial(&cfg.gateway, cfg.proxy.as_deref()).await?;

    let host = match cfg.gateway.rfind(':') {
        Some(idx) => &cfg.gateway[..idx],
        None => &cfg.gateway,
    };
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| LinkError::Tls(format!("invalid server name '{host}': {e}")))?;

    let connector = TlsConnector::from(tls);
    let mut tls_stream =
        match tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, stream)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Err(LinkError::Tls(e.to_string())),
            Err(_) => return Err(LinkError::Tls("TLS connect timed out".to_string())),
        };

    let greeting = format!("{GREETING_PREFIX} {} {}\n", cfg.agent_id, cfg.token);
    let greeting_exchange = async {
        tls_stream
            .write_all(greeting.as_bytes())
            .await
            .map_err(|_| LinkError::Greeting("failed to send greeting".to_string()))?;
        tls_stream
            .flush()
            .await
            .map_err(|_| LinkError::Greeting("failed to flush greeting".to_string()))?;

        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            if buf.len() >= 512 {
                return Err(LinkError::Greeting("answer too long".to_string()));
            }
            let n = tls_stream
                .read(&mut byte)
                .await
                .map_err(|e| LinkError::Greeting(format!("read error: {e}")))?;
            if n == 0 {
                return Err(LinkError::Greeting(
                    "the gateway closed the link before answering".to_string(),
                ));
            }
            if byte[0] == b'\n' {
                break;
            }
            buf.push(byte[0]);
        }

        if buf.ends_with(b"\r") {
            buf.pop();
        }
        let line = String::from_utf8_lossy(&buf);

        if line == "OK" {
            Ok(tls_stream)
        } else if let Some(reason) = line.strip_prefix("REFUSED ") {
            Err(LinkError::Refused(sanitize_reason(reason)))
        } else {
            Err(LinkError::Refused(sanitize_reason(&line)))
        }
    };

    match tokio::time::timeout(CONNECT_TIMEOUT, greeting_exchange).await {
        Ok(res) => res,
        Err(_) => Err(LinkError::Greeting(
            "no answer from the gateway".to_string(),
        )),
    }
}

pub async fn check(cfg: &Config, tls: Arc<rustls::ClientConfig>) -> Result<(), LinkError> {
    let mut stream = open(cfg, tls).await?;
    let _ = stream.shutdown().await;
    Ok(())
}

pub fn backoff_delay(failures: u32, unit_random: f64) -> Duration {
    let base_secs: f64 = if failures >= 7 {
        60.0
    } else {
        (1u32 << failures) as f64
    };
    let ur = unit_random.clamp(0.0, 1.0);
    let delay_secs = (base_secs * (0.5 + 0.5 * ur)).clamp(1.0, 60.0);
    Duration::from_secs_f64(delay_secs)
}

fn unit_random() -> f64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u128(nanos);
    let val = hasher.finish();
    ((val >> 11) as f64) / ((1u64 << 53) as f64)
}

async fn wait_for_stop(stop: &mut tokio::sync::watch::Receiver<bool>) {
    while !*stop.borrow() {
        if stop.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn wait_stop_or_delay(
    stop: &mut tokio::sync::watch::Receiver<bool>,
    delay: Duration,
) -> bool {
    if *stop.borrow() {
        return true;
    }
    tokio::select! {
        biased;
        _ = wait_for_stop(stop) => true,
        _ = tokio::time::sleep(delay) => *stop.borrow(),
    }
}

pub async fn run<F, Fut>(
    cfg: Arc<Config>,
    tls: Arc<rustls::ClientConfig>,
    serve: F,
    mut stop: tokio::sync::watch::Receiver<bool>,
) where
    F: Fn(tokio_rustls::client::TlsStream<TcpStream>, tokio::sync::watch::Receiver<bool>) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let mut failures: u32 = 0;
    while !*stop.borrow() {
        let stream = tokio::select! {
            biased;
            _ = wait_for_stop(&mut stop) => return,
            res = open(&cfg, tls.clone()) => match res {
                Ok(s) => s,
                Err(e) => {
                    failures = failures.saturating_add(1);
                    let delay = backoff_delay(failures - 1, unit_random());
                    emit(
                        "link_failed",
                        &[
                            ("stage", serde_json::Value::from(e.stage())),
                            ("error", serde_json::Value::from(e.to_string())),
                            (
                                "retry_in_ms",
                                serde_json::Value::from(delay.as_millis() as u64),
                            ),
                        ],
                    );
                    if wait_stop_or_delay(&mut stop, delay).await {
                        return;
                    }
                    continue;
                }
            },
        };

        let mut fields = vec![("gateway", serde_json::Value::from(cfg.gateway.clone()))];
        if let Some(ref proxy) = cfg.proxy {
            fields.push(("proxy", serde_json::Value::from(proxy.clone())));
        }
        emit("link_up", &fields);

        let up = Instant::now();
        let result = serve(stream, stop.clone()).await;

        if up.elapsed() >= Duration::from_secs(60) {
            failures = 0;
        }
        failures = failures.saturating_add(1);
        let delay = backoff_delay(failures - 1, unit_random());

        let elapsed_ms = up.elapsed().as_millis() as u64;
        let mut down_fields = vec![("after_ms", serde_json::Value::from(elapsed_ms))];
        if let Err(ref err_text) = result {
            down_fields.push(("error", serde_json::Value::from(err_text.clone())));
        }
        down_fields.push((
            "retry_in_ms",
            serde_json::Value::from(delay.as_millis() as u64),
        ));
        emit("link_down", &down_fields);

        if wait_stop_or_delay(&mut stop, delay).await {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_backoff_delay_exact_failures() {
        let eps = 1e-6;
        // 0 -> 1 s both (0.0 and 1.0)
        assert!((backoff_delay(0, 0.0).as_secs_f64() - 1.0).abs() < eps);
        assert!((backoff_delay(0, 1.0).as_secs_f64() - 1.0).abs() < eps);

        // 1 -> 1 s and 2 s
        assert!((backoff_delay(1, 0.0).as_secs_f64() - 1.0).abs() < eps);
        assert!((backoff_delay(1, 1.0).as_secs_f64() - 2.0).abs() < eps);

        // 2 -> 2 s and 4 s
        assert!((backoff_delay(2, 0.0).as_secs_f64() - 2.0).abs() < eps);
        assert!((backoff_delay(2, 1.0).as_secs_f64() - 4.0).abs() < eps);

        // 6 -> 32 s and 60 s
        assert!((backoff_delay(6, 0.0).as_secs_f64() - 32.0).abs() < eps);
        assert!((backoff_delay(6, 1.0).as_secs_f64() - 60.0).abs() < eps);

        // 7 and 100 -> 30 s and 60 s
        assert!((backoff_delay(7, 0.0).as_secs_f64() - 30.0).abs() < eps);
        assert!((backoff_delay(7, 1.0).as_secs_f64() - 60.0).abs() < eps);
        assert!((backoff_delay(100, 0.0).as_secs_f64() - 30.0).abs() < eps);
        assert!((backoff_delay(100, 1.0).as_secs_f64() - 60.0).abs() < eps);
    }

    #[test]
    fn test_backoff_delay_clamping() {
        for f in [0, 1, 2, 5, 6, 7, 10, 50, 100] {
            for ur in [-1.0, 0.3, 2.0] {
                let d = backoff_delay(f, ur);
                assert!(d >= Duration::from_secs(1));
                assert!(d <= Duration::from_secs(60));
            }
        }
    }

    #[test]
    fn test_roots() {
        let roots = builtin_roots().expect("builtin_roots failed");
        assert!(!roots.is_empty());

        let err = roots_from_pem(b"nothing").expect_err("should fail with invalid pem");
        assert_eq!(err, "no certificates found in PEM");
    }

    #[test]
    fn test_link_error_stages_and_display() {
        let dial = LinkError::Dial("dial err".into());
        assert_eq!(dial.stage(), "dial");
        assert_eq!(dial.to_string(), "dial err");

        let proxy = LinkError::Proxy("proxy err".into());
        assert_eq!(proxy.stage(), "proxy");
        assert_eq!(proxy.to_string(), "proxy err");

        let tls = LinkError::Tls("tls err".into());
        assert_eq!(tls.stage(), "tls");
        assert_eq!(tls.to_string(), "tls err");

        let greeting = LinkError::Greeting("greet err".into());
        assert_eq!(greeting.stage(), "greeting");
        assert_eq!(greeting.to_string(), "greet err");

        let refused = LinkError::Refused("bad_token".into());
        assert_eq!(refused.stage(), "refused");
        assert_eq!(refused.to_string(), "refused by the gateway: bad_token");
    }

    #[test]
    fn test_sanitize_reason() {
        assert_eq!(sanitize_reason("invalid_token"), "invalid_token");
        assert_eq!(sanitize_reason("bad reason!\x07"), "badreason");
        assert_eq!(sanitize_reason(""), "unspecified");
        let long_str = "a".repeat(100);
        assert_eq!(sanitize_reason(&long_str), "a".repeat(64));
    }

    #[test]
    fn test_server_name() {
        assert!(ServerName::try_from("localhost".to_string()).is_ok());
        assert!(ServerName::try_from("127.0.0.1".to_string()).is_ok());
    }

    #[test]
    fn test_unit_random_range() {
        for _ in 0..1000 {
            let r = unit_random();
            assert!(r >= 0.0);
            assert!(r < 1.0);
        }
    }

    #[tokio::test]
    async fn test_dial_no_proxy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            drop(stream);
        });

        let stream = dial(&addr.to_string(), None).await;
        assert!(stream.is_ok());
        let _ = server.await;

        // Non-listening port
        let fail = dial("127.0.0.1:1", None).await;
        assert!(matches!(fail, Err(LinkError::Dial(_))));
    }

    #[tokio::test]
    async fn test_dial_with_proxy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let proxy_addr = listener.local_addr().expect("proxy addr");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut b).await.expect("read");
                buf.push(b[0]);
            }
            let req = String::from_utf8_lossy(&buf);
            assert!(req.starts_with("CONNECT agent.example.net:443 HTTP/1.1\r\n"));
            stream
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .expect("write");
        });

        let res = dial("agent.example.net:443", Some(&proxy_addr.to_string())).await;
        assert!(res.is_ok());
        let _ = server.await;

        // Proxy refusing
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let proxy_addr = listener.local_addr().expect("proxy addr");

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut b).await.expect("read");
                buf.push(b[0]);
            }
            stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                .await
                .expect("write");
        });

        let res = dial("agent.example.net:443", Some(&proxy_addr.to_string())).await;
        assert_eq!(
            res.expect_err("proxy should refuse"),
            LinkError::Proxy("proxy refused CONNECT: HTTP/1.1 403 Forbidden".to_string())
        );
        let _ = server.await;
    }
}

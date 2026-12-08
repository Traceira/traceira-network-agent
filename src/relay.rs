use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::allow::AllowList;
use crate::audit::{ConnectionRecord, connection, connection_open};
use crate::rate::RateLimiter;
use crate::session::{Body, empty};

pub const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
// Bursts wait for slots within the tools' usual 10 s connect timeout and are refused past it.
pub const RATE_QUEUE_MAX: Duration = Duration::from_secs(10);
pub const ADDRESS_HEADER: &str = "x-traceira-address";
pub const REFUSAL_HEADER: &str = "x-traceira-refusal";
pub type ResolveFuture = Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>>;
pub type Resolver = Arc<dyn Fn(String, u16) -> ResolveFuture + Send + Sync>;

pub fn system_resolver() -> Resolver {
    Arc::new(|host: String, port: u16| {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), port)).await?;
            Ok(addrs.map(|sa| sa.ip()).collect())
        })
    })
}

pub struct Relay {
    allow: AllowList,
    rate: Option<RateLimiter>,
    resolver: Resolver,
}

impl Relay {
    pub fn new(allow: AllowList, max_rate_per_second: Option<u32>) -> Relay {
        Self::with_resolver(allow, max_rate_per_second, system_resolver())
    }

    pub fn with_resolver(
        allow: AllowList,
        max_rate_per_second: Option<u32>,
        resolver: Resolver,
    ) -> Relay {
        Relay {
            allow,
            rate: max_rate_per_second.map(RateLimiter::new),
            resolver,
        }
    }
}

struct Counted<T> {
    inner: T,
    bytes_in: Arc<AtomicU64>,
    bytes_out: Arc<AtomicU64>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        let after = buf.filled().len();
        if after > before {
            self.bytes_in
                .fetch_add((after - before) as u64, Ordering::Relaxed);
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res {
            self.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn refusal_response(
    reason: &str,
    address: Option<Ipv4Addr>,
    port: u16,
    name: Option<String>,
    start: Instant,
) -> Response<Body> {
    connection(&ConnectionRecord {
        address,
        port,
        name,
        result: reason.to_string(),
        bytes_in: 0,
        bytes_out: 0,
        duration_ms: start.elapsed().as_millis() as u64,
        queued_ms: 0,
    });

    let mut res = empty(StatusCode::FORBIDDEN);
    if let Ok(val) = hyper::header::HeaderValue::from_str(reason) {
        res.headers_mut().insert(REFUSAL_HEADER, val);
    }
    res
}

pub async fn handle(relay: Arc<Relay>, mut req: Request<hyper::body::Incoming>) -> Response<Body> {
    let start = Instant::now();

    if req.method() != Method::CONNECT {
        return empty(StatusCode::NOT_FOUND);
    }

    // Target authority
    let authority = match req.uri().authority() {
        Some(auth) => auth,
        None => return refusal_response("not_allowed", None, 0, None, start),
    };

    let port = match authority.port_u16() {
        Some(p) if p > 0 => p,
        _ => return refusal_response("not_allowed", None, 0, None, start),
    };

    let host_str = authority.host();
    if host_str.is_empty() {
        return refusal_response("not_allowed", None, port, None, start);
    }

    let trimmed = host_str.trim_start_matches('[').trim_end_matches(']');
    if host_str.starts_with('[')
        || host_str.ends_with(']')
        || host_str.parse::<Ipv6Addr>().is_ok()
        || trimmed.parse::<Ipv6Addr>().is_ok()
    {
        return refusal_response("not_allowed", None, port, None, start);
    }

    let (candidates, host_name, ipv4_lit) = if let Ok(ipv4) = host_str.parse::<Ipv4Addr>() {
        (vec![ipv4], None, Some(ipv4))
    } else {
        let name = host_str.to_string();
        let resolve_fut = (relay.resolver)(name.clone(), port);
        let ips = match tokio::time::timeout(DIAL_TIMEOUT, resolve_fut).await {
            Ok(Ok(addrs)) => addrs,
            _ => return refusal_response("resolve_failed", None, port, Some(name), start),
        };

        let mut ipv4_candidates = Vec::new();
        for ip in ips {
            if let IpAddr::V4(v4) = ip
                && !ipv4_candidates.contains(&v4)
            {
                ipv4_candidates.push(v4);
            }
        }

        if ipv4_candidates.is_empty() {
            return refusal_response("resolve_failed", None, port, Some(name), start);
        }

        (ipv4_candidates, Some(name), None)
    };

    // Allow-list
    let chosen = match candidates
        .into_iter()
        .find(|&c| relay.allow.permits(IpAddr::V4(c), port))
    {
        Some(addr) => addr,
        None => {
            return refusal_response("not_allowed", ipv4_lit, port, host_name, start);
        }
    };

    // Local rate
    let queued_ms = if let Some(ref limiter) = relay.rate {
        let Some(wait) = limiter.reserve_at(Instant::now(), RATE_QUEUE_MAX) else {
            return refusal_response("rate_limited", Some(chosen), port, host_name, start);
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        wait.as_millis() as u64
    } else {
        0
    };

    // Upgrade future and dial
    let upgrade = hyper::upgrade::on(&mut req);

    let tcp_stream =
        match tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect((chosen, port))).await {
            Ok(Ok(stream)) => stream,
            _ => {
                return refusal_response("dial_failed", Some(chosen), port, host_name, start);
            }
        };

    // Success response and background copy task
    connection_open(chosen, port, host_name.as_deref());
    let bytes_in = Arc::new(AtomicU64::new(0));
    let bytes_out = Arc::new(AtomicU64::new(0));

    let counted_tcp = Counted {
        inner: tcp_stream,
        bytes_in: Arc::clone(&bytes_in),
        bytes_out: Arc::clone(&bytes_out),
    };

    tokio::spawn(async move {
        if let Ok(upgraded) = upgrade.await {
            let mut upgraded_io = TokioIo::new(upgraded);
            let mut target_io = counted_tcp;
            let _ = tokio::io::copy_bidirectional(&mut upgraded_io, &mut target_io).await;
        }
        connection(&ConnectionRecord {
            address: Some(chosen),
            port,
            name: host_name,
            result: "ok".to_string(),
            bytes_in: bytes_in.load(Ordering::Relaxed),
            bytes_out: bytes_out.load(Ordering::Relaxed),
            duration_ms: start.elapsed().as_millis() as u64,
            queued_ms,
        });
    });

    let mut res = empty(StatusCode::OK);
    if let Ok(val) = hyper::header::HeaderValue::from_str(&chosen.to_string()) {
        res.headers_mut().insert(ADDRESS_HEADER, val);
    }
    res
}

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};

use crate::discover::{self, Discovery};
use crate::relay::{self, Relay};

pub type Body = BoxBody<Bytes, Infallible>;
pub const PING_INTERVAL: Duration = Duration::from_secs(30);
pub const PING_TIMEOUT: Duration = Duration::from_secs(30);
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
pub const STREAM_WINDOW: u32 = 256 * 1024;
pub const CONN_WINDOW: u32 = 8 * 1024 * 1024;

pub fn empty(status: StatusCode) -> Response<Body> {
    let mut res = Response::new(Empty::new().boxed());
    *res.status_mut() = status;
    res
}

async fn handle(
    relay: Arc<Relay>,
    discovery: Arc<Discovery>,
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Body>, Infallible> {
    if req.method() == Method::CONNECT {
        Ok(relay::handle(relay, req).await)
    } else if req.method() == Method::POST && req.uri().path() == "/v1/discover" {
        Ok(discover::handle(discovery, req).await)
    } else {
        Ok(empty(StatusCode::NOT_FOUND))
    }
}

pub async fn serve<S>(
    stream: S,
    mut stop: tokio::sync::watch::Receiver<bool>,
    relay: Arc<Relay>,
    discovery: Arc<Discovery>,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let mut builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .keep_alive_interval(Some(PING_INTERVAL))
        .keep_alive_timeout(PING_TIMEOUT)
        .max_concurrent_streams(u32::MAX)
        .initial_stream_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONN_WINDOW);

    let conn = builder.serve_connection(
        io,
        hyper::service::service_fn(move |req| {
            let relay = relay.clone();
            let discovery = discovery.clone();
            async move { handle(relay, discovery, req).await }
        }),
    );
    tokio::pin!(conn);

    let stop_signal = async {
        let _ = stop.wait_for(|&val| val).await;
    };

    tokio::select! {
        res = &mut conn => {
            res.map_err(|e| e.to_string())
        }
        _ = stop_signal => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(SHUTDOWN_GRACE, conn).await;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allow::AllowList;
    use http::{Request, StatusCode};
    use std::time::Instant;
    use tokio::sync::watch;
    #[tokio::test]
    async fn test_serve() {
        let (server_stream, client_stream) = tokio::io::duplex(1 << 20);
        let (stop_tx, stop_rx) = watch::channel(false);

        let allow =
            AllowList::parse(&["127.0.0.1/32".to_string()], None).expect("allowlist parse failed");
        let relay = Arc::new(Relay::new(allow, None));
        let serve_handle = tokio::spawn(serve(
            server_stream,
            stop_rx,
            relay,
            Arc::new(Discovery::new(
                AllowList::parse(&["127.0.0.1/32".to_string()], None)
                    .expect("allowlist parse failed"),
                None,
            )),
        ));

        let (mut client, h2_conn) = h2::client::handshake(client_stream)
            .await
            .expect("h2 handshake failed");

        let h2_conn_handle = tokio::spawn(h2_conn);

        let request = Request::builder()
            .method("GET")
            .uri("http://agent.example/x")
            .body(())
            .expect("request builder failed");

        let (response_fut, _) = client
            .send_request(request, true)
            .expect("send request failed");
        let response = response_fut.await.expect("receive response failed");
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let start = Instant::now();
        stop_tx.send(true).expect("stop send failed");

        let serve_result = serve_handle.await.expect("serve task panicked");
        assert_eq!(serve_result, Ok(()));
        assert!(start.elapsed() < Duration::from_secs(6));

        let conn_res = h2_conn_handle.await.expect("h2 conn task panicked");
        assert!(conn_res.is_ok());
    }
}

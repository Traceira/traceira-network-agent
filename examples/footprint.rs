//! Measuring driver for traceira_agent footprint.
//!
//! Measures peak RSS of the agent binary across four workload points:
//! `idle`, `relay-8`, `relay-1000`, and `discovery`.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use h2::client::SendRequest;
use hyper::body::Bytes;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::TlsAcceptor;

struct TempDirGuard {
    path: PathBuf,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct CliArgs {
    agent_binary: PathBuf,
    runs: usize,
    idle_secs: u64,
    limit_kib: Option<u64>,
}

fn parse_cli_args() -> Result<CliArgs, ()> {
    let mut args = std::env::args().skip(1);
    let mut agent_binary = None;
    let mut runs = 3usize;
    let mut idle_secs = 60u64;
    let mut limit_kib = None;

    while let Some(arg) = args.next() {
        if arg == "--runs" {
            let val = args.next().ok_or(())?;
            runs = val.parse::<usize>().map_err(|_| ())?;
            if runs == 0 {
                return Err(());
            }
        } else if let Some(val) = arg.strip_prefix("--runs=") {
            runs = val.parse::<usize>().map_err(|_| ())?;
            if runs == 0 {
                return Err(());
            }
        } else if arg == "--idle-secs" {
            let val = args.next().ok_or(())?;
            idle_secs = val.parse::<u64>().map_err(|_| ())?;
        } else if let Some(val) = arg.strip_prefix("--idle-secs=") {
            idle_secs = val.parse::<u64>().map_err(|_| ())?;
        } else if arg == "--limit-kib" {
            let val = args.next().ok_or(())?;
            limit_kib = Some(val.parse::<u64>().map_err(|_| ())?);
        } else if let Some(val) = arg.strip_prefix("--limit-kib=") {
            limit_kib = Some(val.parse::<u64>().map_err(|_| ())?);
        } else if arg.starts_with("--") {
            return Err(());
        } else {
            if agent_binary.is_some() {
                return Err(());
            }
            agent_binary = Some(PathBuf::from(arg));
        }
    }

    let agent_binary = agent_binary.ok_or(())?;
    Ok(CliArgs {
        agent_binary,
        runs,
        idle_secs,
        limit_kib,
    })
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
    let issuer = Issuer::from_params(&ca_p, ca_key);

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

fn civil_from_days(mut z: i64) -> (i64, u32, u32) {
    z += 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

fn format_utc_rfc3339(time: std::time::SystemTime) -> String {
    let duration = time
        .duration_since(std::time::UNIX_EPOCH)
        .expect("time must be after Unix epoch");
    let total_secs = duration.as_secs();
    let days = (total_secs / 86400) as i64;
    let rem_secs = total_secs % 86400;
    let hours = rem_secs / 3600;
    let minutes = (rem_secs % 3600) / 60;
    let seconds = rem_secs % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{seconds:02}Z")
}

async fn send_exact(
    send_stream: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
) -> Result<(), String> {
    while !data.is_empty() {
        send_stream.reserve_capacity(data.len());
        let mut cap = send_stream.capacity();
        if cap == 0 {
            cap = std::future::poll_fn(|cx| send_stream.poll_capacity(cx))
                .await
                .ok_or_else(|| "stream closed while waiting for capacity".to_string())?
                .map_err(|e| format!("poll_capacity error: {e}"))?;
        }
        let chunk_size = cap.min(data.len());
        let chunk = data.split_to(chunk_size);
        send_stream
            .send_data(chunk, false)
            .map_err(|e| format!("send_data error: {e}"))?;
    }
    Ok(())
}

async fn recv_exact(recv_stream: &mut h2::RecvStream, needed: usize) -> Result<(), String> {
    let mut total = 0;
    while total < needed {
        let chunk = recv_stream
            .data()
            .await
            .ok_or_else(|| "recv_stream unexpected EOF".to_string())?
            .map_err(|e| format!("recv data error: {e}"))?;
        let len = chunk.len();
        recv_stream
            .flow_control()
            .release_capacity(len)
            .map_err(|e| format!("release_capacity error: {e}"))?;
        total += len;
    }
    Ok(())
}

struct ActiveStream {
    _send: h2::SendStream<Bytes>,
    _recv: h2::RecvStream,
}

async fn open_and_echo_stream(
    client: SendRequest<Bytes>,
    echo_port: u16,
) -> Result<ActiveStream, String> {
    let mut client = client
        .ready()
        .await
        .map_err(|e| format!("client ready error: {e}"))?;

    let req = http::Request::builder()
        .method(http::Method::CONNECT)
        .uri(format!("127.0.0.1:{echo_port}"))
        .body(())
        .map_err(|e| format!("build CONNECT request error: {e}"))?;

    let (response_fut, mut send_stream) = client
        .send_request(req, false)
        .map_err(|e| format!("send_request error: {e}"))?;

    let response = response_fut
        .await
        .map_err(|e| format!("await CONNECT response error: {e}"))?;

    if response.status() != http::StatusCode::OK {
        return Err(format!(
            "expected HTTP 200 on CONNECT, got {}",
            response.status()
        ));
    }

    let mut recv_stream = response.into_body();
    let data_to_send = Bytes::from(vec![0x42u8; 16384]);

    tokio::try_join!(
        send_exact(&mut send_stream, data_to_send),
        recv_exact(&mut recv_stream, 16384),
    )?;

    Ok(ActiveStream {
        _send: send_stream,
        _recv: recv_stream,
    })
}

async fn do_point_work(
    point: &str,
    client: &mut SendRequest<Bytes>,
    echo_port: u16,
    idle_secs: u64,
) -> Result<(), String> {
    match point {
        "idle" => {
            tokio::time::sleep(Duration::from_secs(idle_secs)).await;
        }
        "relay-8" | "relay-1000" => {
            let n: usize = if point == "relay-8" { 8 } else { 1000 };
            let mut all_streams = Vec::with_capacity(n);
            let mut remaining = n;
            while remaining > 0 {
                let batch_size = remaining.min(100);
                let mut set: tokio::task::JoinSet<Result<ActiveStream, String>> =
                    tokio::task::JoinSet::new();
                for _ in 0..batch_size {
                    set.spawn(open_and_echo_stream(client.clone(), echo_port));
                }
                while let Some(res) = set.join_next().await {
                    match res {
                        Ok(Ok(stream)) => all_streams.push(stream),
                        Ok(Err(e)) => return Err(e),
                        Err(join_err) => {
                            return Err(format!("stream task panicked: {join_err}"));
                        }
                    }
                }
                remaining -= batch_size;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(all_streams);
        }
        "discovery" => {
            let deadline_str =
                format_utc_rfc3339(std::time::SystemTime::now() + Duration::from_secs(600));
            let ports = vec![echo_port, 1, 2, 3, 4, 5, 6, 7, 8, 9];
            let body_json = serde_json::json!({
                "orderId": "footprint",
                "ranges": ["127.0.0.0/24"],
                "ports": ports,
                "ratePerSecond": 1000,
                "concurrency": 1000,
                "deadline": deadline_str,
            })
            .to_string();

            let req = http::Request::builder()
                .method(http::Method::POST)
                .uri("http://agent.example/v1/discover")
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(())
                .map_err(|e| format!("build discover request error: {e}"))?;

            let mut ready_client = client
                .clone()
                .ready()
                .await
                .map_err(|e| format!("client ready for discover: {e}"))?;

            let (response_fut, mut send_stream) = ready_client
                .send_request(req, false)
                .map_err(|e| format!("send discover request error: {e}"))?;

            send_stream.reserve_capacity(body_json.len());
            send_stream
                .send_data(Bytes::from(body_json), true)
                .map_err(|e| format!("send discover body error: {e}"))?;

            let response = response_fut
                .await
                .map_err(|e| format!("await discover response error: {e}"))?;

            if response.status() != http::StatusCode::OK {
                return Err(format!(
                    "expected HTTP 200 on discover, got {}",
                    response.status()
                ));
            }

            let mut recv_stream = response.into_body();
            let mut body_bytes = Vec::new();
            while let Some(chunk_res) = recv_stream.data().await {
                let chunk = chunk_res.map_err(|e| format!("read discover chunk: {e}"))?;
                let len = chunk.len();
                recv_stream
                    .flow_control()
                    .release_capacity(len)
                    .map_err(|e| format!("release discover capacity: {e}"))?;
                body_bytes.extend_from_slice(&chunk);
            }

            let body_str = String::from_utf8_lossy(&body_bytes);
            let _line_count = body_str.lines().filter(|l| !l.trim().is_empty()).count();
        }
        _ => return Err(format!("unknown point: {point}")),
    }
    Ok(())
}

struct Setup {
    agent_binary: PathBuf,
    temp_dir: PathBuf,
    ca_pem_path: PathBuf,
    token_path: PathBuf,
    server_tls: Arc<rustls::ServerConfig>,
    echo_port: u16,
    idle_secs: u64,
}

async fn run_single_point(point: &str, setup: &Setup) -> Result<u64, String> {
    let gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind gateway listener: {e}"))?;
    let gw_port = gw_listener
        .local_addr()
        .map_err(|e| format!("gw listener local_addr: {e}"))?
        .port();

    let config_path = setup.temp_dir.join("config.toml");
    let config_content = format!(
        "gateway = \"127.0.0.1:{gw_port}\"\nagent_id = \"3f2504e0-4f89-41d3-9a0c-0305e82c3301\"\ntoken_file = '{}'\nallow = [\"127.0.0.0/8\"]\n",
        setup.token_path.display()
    );
    std::fs::write(&config_path, config_content).map_err(|e| format!("write config.toml: {e}"))?;

    let mut child = tokio::process::Command::new(&setup.agent_binary)
        .arg(&config_path)
        .arg(&setup.ca_pem_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn agent binary: {e}"))?;

    let mut stderr_pipe = child.stderr.take().ok_or("stderr not captured")?;
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stderr_pipe.read_to_end(&mut buf).await;
        buf
    });

    let (tcp_stream, _) = tokio::time::timeout(Duration::from_secs(30), gw_listener.accept())
        .await
        .map_err(|_| "timeout (30s) waiting for agent TCP connection".to_string())?
        .map_err(|e| format!("accept TCP connection: {e}"))?;

    let acceptor = TlsAcceptor::from(setup.server_tls.clone());
    let mut tls_stream = acceptor
        .accept(tcp_stream)
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let mut greet_buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        if greet_buf.len() >= 1024 {
            return Err("greeting line exceeded 1024 bytes".to_string());
        }
        match tls_stream.read(&mut byte).await {
            Ok(1) => {
                if byte[0] == b'\n' {
                    break;
                }
                greet_buf.push(byte[0]);
            }
            Ok(_) => return Err("unexpected EOF reading greeting".to_string()),
            Err(e) => return Err(format!("reading greeting error: {e}")),
        }
    }

    tls_stream
        .write_all(b"OK\n")
        .await
        .map_err(|e| format!("write OK: {e}"))?;
    tls_stream
        .flush()
        .await
        .map_err(|e| format!("flush OK: {e}"))?;

    let (mut client, h2_conn) = h2::client::handshake(tls_stream)
        .await
        .map_err(|e| format!("h2 handshake error: {e}"))?;

    let h2_task = tokio::spawn(async move {
        let _ = h2_conn.await;
    });

    let point_res = do_point_work(point, &mut client, setup.echo_port, setup.idle_secs).await;
    if let Err(e) = point_res {
        drop(child.stdin.take());
        let _ = child.kill().await;
        return Err(e);
    }

    drop(child.stdin.take());

    let exit_status = tokio::time::timeout(Duration::from_secs(30), child.wait()).await;
    match exit_status {
        Ok(Ok(_status)) => {}
        Ok(Err(e)) => {
            let _ = child.kill().await;
            return Err(format!("error waiting for agent: {e}"));
        }
        Err(_) => {
            let _ = child.kill().await;
            return Err("timeout (30s) waiting for agent to exit".to_string());
        }
    }

    let stderr_bytes = stderr_task
        .await
        .map_err(|e| format!("stderr task error: {e}"))?;
    let stderr_str = String::from_utf8_lossy(&stderr_bytes);

    let mut peak_rss = None;
    for line in stderr_str.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("peak_rss_bytes=")
            && let Ok(bytes) = rest.trim().parse::<u64>()
        {
            peak_rss = Some(bytes);
        }
    }

    let peak_rss_bytes = peak_rss
        .ok_or_else(|| format!("missing peak_rss_bytes= in stderr. Full stderr:\n{stderr_str}"))?;

    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(1), h2_task).await;

    let kib = peak_rss_bytes / 1024;
    Ok(kib)
}

fn print_results(runs: usize, results: &[(&str, Vec<u64>)], limit_kib: Option<u64>) -> bool {
    print!("{:<13}", "point");
    for i in 1..=runs {
        print!("run{i} KiB   ");
    }
    println!("max KiB");

    for (pt, pt_runs) in results {
        print!("{:<13}", pt);
        for (i, val) in pt_runs.iter().enumerate() {
            let col_w = format!("run{} KiB", i + 1).len();
            print!("{:>width$}   ", val, width = col_w);
        }
        let max_kib = pt_runs.iter().copied().max().unwrap_or(0);
        println!("{:>7}", max_kib);
    }

    let mut any_failed = false;
    if let Some(limit) = limit_kib {
        for (pt, pt_runs) in results {
            let max_kib = pt_runs.iter().copied().max().unwrap_or(0);
            if max_kib <= limit {
                println!("ok   {pt}: {max_kib} KiB <= limit {limit} KiB");
            } else {
                println!("FAIL {pt}: {max_kib} KiB > limit {limit} KiB");
                any_failed = true;
            }
        }
    }

    !any_failed
}

async fn run(args: CliArgs) -> Result<bool, String> {
    let temp_dir_path =
        std::env::temp_dir().join(format!("traceira-footprint-{}", std::process::id()));
    std::fs::create_dir_all(&temp_dir_path).map_err(|e| format!("create temp dir failed: {e}"))?;
    let _temp_dir_guard = TempDirGuard {
        path: temp_dir_path.clone(),
    };

    let ca = make_ca("footprint-ca");
    let server_tls = server_tls(&ca);

    let ca_pem_path = temp_dir_path.join("ca.pem");
    std::fs::write(&ca_pem_path, ca.0.pem().as_bytes())
        .map_err(|e| format!("write ca.pem failed: {e}"))?;

    let token_path = temp_dir_path.join("token");
    std::fs::write(&token_path, "footprint-token")
        .map_err(|e| format!("write token failed: {e}"))?;

    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("bind echo listener failed: {e}"))?;
    let echo_port = echo_listener
        .local_addr()
        .map_err(|e| format!("echo listener local_addr failed: {e}"))?
        .port();

    tokio::spawn(async move {
        loop {
            let (socket, _) = match echo_listener.accept().await {
                Ok(s) => s,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.into_split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    });

    let setup = Setup {
        agent_binary: args.agent_binary,
        temp_dir: temp_dir_path,
        ca_pem_path,
        token_path,
        server_tls,
        echo_port,
        idle_secs: args.idle_secs,
    };

    let points = ["idle", "relay-8", "relay-1000", "discovery"];
    let mut all_results = Vec::new();

    for point in points {
        let mut point_runs = Vec::with_capacity(args.runs);
        for run_idx in 1..=args.runs {
            eprintln!("{point} run {run_idx}/{}...", args.runs);
            let kib = run_single_point(point, &setup).await?;
            eprintln!("{point} run {run_idx}/{}: {kib} KiB", args.runs);
            point_runs.push(kib);
        }
        all_results.push((point, point_runs));
    }

    let success = print_results(args.runs, &all_results, args.limit_kib);
    Ok(success)
}

#[tokio::main]
async fn main() {
    let args = match parse_cli_args() {
        Ok(a) => a,
        Err(()) => {
            eprintln!("Usage: footprint <agent-binary> [--runs N] [--idle-secs S] [--limit-kib K]");
            std::process::exit(2);
        }
    };

    let exit_code = match run(args).await {
        Ok(true) => 0,
        Ok(false) => 1,
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    };

    std::process::exit(exit_code);
}

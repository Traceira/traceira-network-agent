use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::rate::{Pacer, Start};
use hyper::body::Bytes;
use std::net::IpAddr;
use std::task::{Context, Poll};
use std::time::Instant;

use crate::allow::AllowList;
use crate::audit::DiscoveryRecord;
use crate::relay::REFUSAL_HEADER;
use crate::session::{Body, empty};
use http_body_util::BodyExt;
use hyper::StatusCode;
use hyper::body::Frame;

#[derive(Debug, Clone, PartialEq)]
pub struct Order {
    pub order_id: String,
    pub ranges: Vec<(u32, u8)>,
    pub ports: Vec<u16>,
    pub rate_per_second: f64,
    pub concurrency: usize,
    pub deadline: SystemTime,
}

/// What an order asked for that the allow-list refuses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Skipped {
    pub ranges: Vec<(u32, u8)>,
    pub ports: Vec<u16>,
}

/// The order narrowed to the allow-list: ranges the list contains whole, ports it permits, everything
/// else unchanged; and what was left out.
pub fn narrow_to_allowed(order: &Order, allow: &AllowList) -> (Order, Skipped) {
    let (ranges, skipped_ranges) = order
        .ranges
        .iter()
        .copied()
        .partition(|&(net, prefix)| allow.contains_range(net, prefix));
    let (ports, skipped_ports) = order
        .ports
        .iter()
        .copied()
        .partition(|&port| allow.permits_port(port));
    let narrowed = Order {
        order_id: order.order_id.clone(),
        ranges,
        ports,
        rate_per_second: order.rate_per_second,
        concurrency: order.concurrency,
        deadline: order.deadline,
    };
    let skipped = Skipped {
        ranges: skipped_ranges,
        ports: skipped_ports,
    };
    (narrowed, skipped)
}

fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 => 31,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        3 => 31,
        4 => 30,
        5 => 31,
        6 => 30,
        7 => 31,
        8 => 31,
        9 => 30,
        10 => 31,
        11 => 30,
        12 => 31,
        _ => 0,
    }
}

fn days_from_civil(mut y: i64, m: u64, d: u64) -> i64 {
    if m <= 2 {
        y -= 1;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * m_adj + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + (doe as i64) - 719468
}

fn parse_2_digits(b: &[u8]) -> Option<u32> {
    if b.len() == 2 && b[0].is_ascii_digit() && b[1].is_ascii_digit() {
        Some(((b[0] - b'0') as u32) * 10 + ((b[1] - b'0') as u32))
    } else {
        None
    }
}

fn parse_4_digits(b: &[u8]) -> Option<u32> {
    if b.len() == 4
        && b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
        && b[3].is_ascii_digit()
    {
        Some(
            ((b[0] - b'0') as u32) * 1000
                + ((b[1] - b'0') as u32) * 100
                + ((b[2] - b'0') as u32) * 10
                + ((b[3] - b'0') as u32),
        )
    } else {
        None
    }
}

pub fn parse_rfc3339_utc(s: &str) -> Option<SystemTime> {
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }

    let year = parse_4_digits(&b[0..4])?;
    let month = parse_2_digits(&b[5..7])?;
    let day = parse_2_digits(&b[8..10])?;
    let hour = parse_2_digits(&b[11..13])?;
    let minute = parse_2_digits(&b[14..16])?;
    let second = parse_2_digits(&b[17..19])?;

    if !(1970..=9999).contains(&year) {
        return None;
    }
    if !(1..=12).contains(&month) {
        return None;
    }
    let max_days = days_in_month(year, month);
    if !(1..=max_days).contains(&day) {
        return None;
    }
    if !(0..=23).contains(&hour) {
        return None;
    }
    if !(0..=59).contains(&minute) {
        return None;
    }
    if !(0..=59).contains(&second) {
        return None;
    }

    let mut nanos: u32 = 0;
    let rem = &b[19..];
    if rem[0] == b'Z' || rem[0] == b'z' {
        if rem.len() != 1 {
            return None;
        }
    } else if rem[0] == b'.' {
        let frac_bytes = &rem[1..];
        let mut digit_count = 0;
        let mut scale = 100_000_000u32;
        let mut z_found = false;

        for (i, &byte) in frac_bytes.iter().enumerate() {
            if byte == b'Z' || byte == b'z' {
                if i + 1 != frac_bytes.len() {
                    return None;
                }
                z_found = true;
                break;
            } else if byte.is_ascii_digit() {
                if digit_count < 9 {
                    nanos += ((byte - b'0') as u32) * scale;
                    scale /= 10;
                }
                digit_count += 1;
            } else {
                return None;
            }
        }

        if !z_found || digit_count == 0 {
            return None;
        }
    } else {
        return None;
    }

    let days = days_from_civil(year as i64, month as u64, day as u64);
    let total_secs =
        (days as u64) * 86_400 + (hour as u64) * 3_600 + (minute as u64) * 60 + (second as u64);
    let duration = Duration::new(total_secs, nanos);
    UNIX_EPOCH.checked_add(duration)
}

pub fn parse_order(body: &[u8]) -> Result<Order, String> {
    let val: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return Err(format!("body: invalid json ({e})")),
    };

    let obj = match val {
        serde_json::Value::Object(map) => map,
        _ => return Err("body: not a JSON object".to_string()),
    };

    let order_id = match obj.get("orderId") {
        None => return Err("orderId: missing".to_string()),
        Some(serde_json::Value::String(s)) => {
            if s.is_empty() {
                return Err("orderId: must not be empty".to_string());
            }
            s.clone()
        }
        Some(_) => return Err("orderId: must be a string".to_string()),
    };

    let ranges_val = match obj.get("ranges") {
        None => return Err("ranges: missing".to_string()),
        Some(serde_json::Value::Array(arr)) => {
            if arr.is_empty() {
                return Err("ranges: empty".to_string());
            }
            arr
        }
        Some(_) => return Err("ranges: must be an array".to_string()),
    };

    let mut ranges = Vec::with_capacity(ranges_val.len());
    for item in ranges_val {
        let s = match item {
            serde_json::Value::String(s) => s.as_str(),
            _ => return Err("ranges: item must be a string".to_string()),
        };

        if s != s.trim() {
            return Err(format!("ranges: {s} is not a.b.c.d/n"));
        }

        let parts: Vec<&str> = s.split('/').collect();
        if parts.len() != 2 {
            return Err(format!("ranges: {s} is not a.b.c.d/n"));
        }

        let ip_str = parts[0];
        let prefix_str = parts[1];

        let ip: Ipv4Addr = match ip_str.parse() {
            Ok(ip) => ip,
            Err(_) => return Err(format!("ranges: {s} is not a.b.c.d/n")),
        };

        if prefix_str.is_empty()
            || !prefix_str.chars().all(|c| c.is_ascii_digit())
            || (prefix_str.len() > 1 && prefix_str.starts_with('0'))
        {
            return Err(format!("ranges: {s} is not a.b.c.d/n"));
        }

        let prefix: u8 = match prefix_str.parse() {
            Ok(p) if p <= 32 => p,
            _ => return Err(format!("ranges: {s} is not a.b.c.d/n")),
        };

        let ip_u32 = u32::from(ip);
        let mask: u32 = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        let net_u32 = ip_u32 & mask;
        ranges.push((net_u32, prefix));
    }

    let ports_val = match obj.get("ports") {
        None => return Err("ports: missing".to_string()),
        Some(serde_json::Value::Array(arr)) => {
            if arr.is_empty() {
                return Err("ports: empty".to_string());
            }
            arr
        }
        Some(_) => return Err("ports: must be an array".to_string()),
    };

    let mut ports = Vec::with_capacity(ports_val.len());
    for item in ports_val {
        let port_num = match item.as_u64() {
            Some(n) => n,
            None => return Err("ports: item must be an integer 1..=65535".to_string()),
        };
        if !(1..=65535).contains(&port_num) {
            return Err(format!("ports: {port_num} is out of range 1..=65535"));
        }
        ports.push(port_num as u16);
    }

    let rate_per_second = match obj.get("ratePerSecond") {
        None => return Err("ratePerSecond: missing".to_string()),
        Some(v) => match v.as_f64() {
            Some(f) if f.is_finite() && f > 0.0 => f,
            Some(_) => return Err("ratePerSecond: must be finite and > 0".to_string()),
            None => return Err("ratePerSecond: must be a number".to_string()),
        },
    };

    let concurrency = match obj.get("concurrency") {
        None => return Err("concurrency: missing".to_string()),
        Some(v) => match v.as_u64() {
            Some(n) if n >= 1 => match usize::try_from(n) {
                Ok(u) => u,
                Err(_) => usize::MAX,
            },
            Some(_) => return Err("concurrency: must be >= 1".to_string()),
            None => return Err("concurrency: must be a non-negative integer >= 1".to_string()),
        },
    };

    let deadline = match obj.get("deadline") {
        None => return Err("deadline: missing".to_string()),
        Some(serde_json::Value::String(s)) => match parse_rfc3339_utc(s) {
            Some(time) => time,
            None => return Err(format!("deadline: invalid format: {s}")),
        },
        Some(_) => return Err("deadline: must be a string".to_string()),
    };

    Ok(Order {
        order_id,
        ranges,
        ports,
        rate_per_second,
        concurrency,
        deadline,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeState {
    Open,
    Closed,
    Filtered,
}

impl ProbeState {
    pub fn as_str(self) -> &'static str {
        match self {
            ProbeState::Open => "open",
            ProbeState::Closed => "closed",
            ProbeState::Filtered => "filtered",
        }
    }
}

pub type ProbeFuture = Pin<Box<dyn Future<Output = ProbeState> + Send>>;
pub type Prober = Arc<dyn Fn(SocketAddrV4) -> ProbeFuture + Send + Sync>;
pub type NameFuture = Pin<Box<dyn Future<Output = Option<String>> + Send>>;
pub type ReverseLookup = Arc<dyn Fn(Ipv4Addr) -> NameFuture + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub probes: u64,
    pub open: u64,
    pub closed: u64,
    pub filtered: u64,
    pub silent_hosts: u64,
    pub result: &'static str,
}

#[derive(Debug)]
enum Outcome {
    Probe(Ipv4Addr, u16, ProbeState),
    Name(Ipv4Addr, Option<String>),
}

struct Host {
    remaining: usize,
    alive: bool,
    held: Vec<u16>,
}

#[derive(serde::Serialize)]
struct ResultLine<'a> {
    host: Ipv4Addr,
    port: u16,
    state: &'a str,
}

#[derive(serde::Serialize)]
struct NameLine<'a> {
    host: Ipv4Addr,
    name: &'a str,
}

#[derive(serde::Serialize)]
struct SkippedLine<'a> {
    skipped: SkippedBody<'a>,
}

#[derive(serde::Serialize)]
struct SkippedBody<'a> {
    #[serde(rename = "orderId")]
    order_id: &'a str,
    ranges: Vec<String>,
    ports: Vec<u16>,
}

#[derive(serde::Serialize)]
struct SummaryLine<'a> {
    summary: SummaryBody<'a>,
}

#[derive(serde::Serialize)]
struct SummaryBody<'a> {
    #[serde(rename = "orderId")]
    order_id: &'a str,
    probes: u64,
    open: u64,
    closed: u64,
    filtered: u64,
    #[serde(rename = "silentHosts")]
    silent_hosts: u64,
    result: &'a str,
}

fn serialize_line<T: serde::Serialize>(value: &T) -> Bytes {
    match serde_json::to_vec(value) {
        Ok(mut vec) => {
            vec.push(b'\n');
            Bytes::from(vec)
        }
        Err(_) => Bytes::new(),
    }
}

async fn send_line<T: serde::Serialize>(tx: &tokio::sync::mpsc::Sender<Bytes>, value: &T) -> bool {
    let bytes = serialize_line(value);
    tx.send(bytes).await.is_ok()
}

struct WorkPairs<'a> {
    ranges: &'a [(u32, u8)],
    ports: &'a [u16],
    range_idx: usize,
    ip_offset: u64,
    port_idx: usize,
}

impl<'a> WorkPairs<'a> {
    fn new(ranges: &'a [(u32, u8)], ports: &'a [u16]) -> Self {
        Self {
            ranges,
            ports,
            range_idx: 0,
            ip_offset: 0,
            port_idx: 0,
        }
    }
}

impl<'a> Iterator for WorkPairs<'a> {
    type Item = (Ipv4Addr, u16, bool);

    fn next(&mut self) -> Option<Self::Item> {
        if self.ports.is_empty() {
            return None;
        }
        while self.range_idx < self.ranges.len() {
            let (net, prefix) = self.ranges[self.range_idx];
            let count = if prefix <= 32 {
                1u64 << (32 - prefix)
            } else {
                0
            };
            if self.ip_offset < count {
                let addr = Ipv4Addr::from(net.wrapping_add(self.ip_offset as u32));
                let port = self.ports[self.port_idx];
                let is_first = self.port_idx == 0;

                self.port_idx += 1;
                if self.port_idx >= self.ports.len() {
                    self.port_idx = 0;
                    self.ip_offset += 1;
                }
                return Some((addr, port, is_first));
            } else {
                self.range_idx += 1;
                self.ip_offset = 0;
                self.port_idx = 0;
            }
        }
        None
    }
}

pub async fn run_order(
    order: &Order,
    per_second: f64,
    pacer: &Pacer,
    prober: &Prober,
    lookup: &ReverseLookup,
    tx: &tokio::sync::mpsc::Sender<Bytes>,
) -> Summary {
    let d = match order.deadline.duration_since(SystemTime::now()) {
        Ok(duration) => duration,
        Err(_) => Duration::ZERO,
    };
    tokio::pin! {
        let deadline_sleep = tokio::time::sleep(d);
    }

    let mut work_pairs = WorkPairs::new(&order.ranges, &order.ports);
    let mut current_pair: Option<(Ipv4Addr, u16, bool)> = None;
    let mut next_try: Option<tokio::time::Instant> = None;
    let mut never = false;

    let mut join_set: tokio::task::JoinSet<Outcome> = tokio::task::JoinSet::new();
    let mut lookup_queue: VecDeque<Ipv4Addr> = VecDeque::new();
    let mut hosts: HashMap<Ipv4Addr, Host> = HashMap::new();

    let spawn_probe = |(addr, port, is_first): (Ipv4Addr, u16, bool),
                       hosts: &mut HashMap<Ipv4Addr, Host>,
                       join_set: &mut tokio::task::JoinSet<Outcome>| {
        if is_first {
            let entry = hosts.entry(addr).or_insert_with(|| Host {
                remaining: 0,
                alive: false,
                held: Vec::new(),
            });
            entry.remaining += order.ports.len();
        }
        let prober = Arc::clone(prober);
        join_set.spawn(async move {
            let state = prober(SocketAddrV4::new(addr, port)).await;
            Outcome::Probe(addr, port, state)
        });
    };
    let mut probes: u64 = 0;
    let mut open: u64 = 0;
    let mut closed: u64 = 0;
    let mut filtered: u64 = 0;
    let mut silent_hosts: u64 = 0;

    let result: &'static str;

    'main_loop: loop {
        while join_set.len() < order.concurrency {
            if let Some(addr) = lookup_queue.pop_front() {
                let lookup = Arc::clone(lookup);
                join_set.spawn(async move {
                    let name = lookup(addr).await;
                    Outcome::Name(addr, name)
                });
            } else {
                break;
            }
        }

        if current_pair.is_none() {
            current_pair = work_pairs.next();
        }

        while current_pair.is_some()
            && join_set.len() < order.concurrency
            && next_try.is_none()
            && !never
        {
            match pacer.try_start(tokio::time::Instant::now(), per_second) {
                Start::Now => {
                    if let Some(pair) = current_pair.take() {
                        spawn_probe(pair, &mut hosts, &mut join_set);
                    }
                    current_pair = work_pairs.next();
                }
                Start::At(t) => {
                    next_try = Some(t);
                    break;
                }
                Start::Never => {
                    never = true;
                    break;
                }
            }
        }

        if current_pair.is_none() && join_set.is_empty() && lookup_queue.is_empty() {
            result = "done";
            break 'main_loop;
        }

        tokio::select! {
            biased;

            _ = tx.closed() => {
                result = "cancelled";
                break 'main_loop;
            }

            _ = &mut deadline_sleep => {
                result = "deadline";
                break 'main_loop;
            }

            res = join_set.join_next(), if !join_set.is_empty() => {
                if let Some(res) = res
                    && let Ok(outcome) = res {
                        match outcome {
                            Outcome::Probe(addr, port, state) => {
                                match state {
                                    ProbeState::Open => open += 1,
                                    ProbeState::Closed => closed += 1,
                                    ProbeState::Filtered => filtered += 1,
                                }
                                probes += 1;

                                let mut lines_to_send: Vec<(Ipv4Addr, u16, &'static str)> = Vec::new();
                                let mut queue_lookup = false;
                                let mut is_silent = false;
                                let mut remove_host = false;

                                if let Some(host) = hosts.get_mut(&addr) {
                                    host.remaining = host.remaining.saturating_sub(1);
                                    match state {
                                        ProbeState::Open | ProbeState::Closed => {
                                            lines_to_send.push((addr, port, state.as_str()));
                                            if !host.alive {
                                                host.alive = true;
                                                for p in host.held.drain(..) {
                                                    lines_to_send.push((addr, p, "filtered"));
                                                }
                                                queue_lookup = true;
                                            }
                                        }
                                        ProbeState::Filtered => {
                                            if host.alive {
                                                lines_to_send.push((addr, port, "filtered"));
                                            } else {
                                                host.held.push(port);
                                            }
                                        }
                                    }

                                    if host.remaining == 0 {
                                        if !host.alive && !host.held.is_empty() {
                                            is_silent = true;
                                        }
                                        remove_host = true;
                                    }
                                }

                                if queue_lookup {
                                    lookup_queue.push_back(addr);
                                }
                                if is_silent {
                                    silent_hosts += 1;
                                }
                                if remove_host {
                                    hosts.remove(&addr);
                                }

                                for (h, p, s) in lines_to_send {
                                    let line = ResultLine {
                                        host: h,
                                        port: p,
                                        state: s,
                                    };
                                    if !send_line(tx, &line).await {
                                        result = "cancelled";
                                        break 'main_loop;
                                    }
                                }
                            }
                            Outcome::Name(addr, maybe_name) => {
                                if let Some(name) = maybe_name {
                                    let line = NameLine {
                                        host: addr,
                                        name: &name,
                                    };
                                    if !send_line(tx, &line).await {
                                        result = "cancelled";
                                        break 'main_loop;
                                    }
                                }
                            }
                        }
                    }
            }

            _ = async {
                if let Some(t) = next_try {
                    tokio::time::sleep_until(t).await;
                } else {
                    std::future::pending::<()>().await;
                }
            }, if next_try.is_some() => {
                next_try = None;
            }
        }
    }

    join_set.abort_all();

    for host in hosts.values() {
        if !host.alive && !host.held.is_empty() {
            silent_hosts += 1;
        }
    }

    let summary = Summary {
        probes,
        open,
        closed,
        filtered,
        silent_hosts,
        result,
    };

    if result != "cancelled" {
        let summary_line = SummaryLine {
            summary: SummaryBody {
                order_id: &order.order_id,
                probes,
                open,
                closed,
                filtered,
                silent_hosts,
                result,
            },
        };
        let _ = tx.send(serialize_line(&summary_line)).await;
    }

    summary
}

pub const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

pub const LOCAL_RETRY: Duration = Duration::from_millis(250);

/// An error raised by this host (out of files, ports or buffers), not an answer from the network.
pub fn is_local_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    !matches!(
        e.kind(),
        ConnectionRefused
            | ConnectionReset
            | ConnectionAborted
            | HostUnreachable
            | NetworkUnreachable
            | TimedOut
            | PermissionDenied
    )
}

pub fn tcp_prober(timeout: Duration) -> Prober {
    Arc::new(move |addr: SocketAddrV4| {
        Box::pin(async move {
            // A local error says nothing about the port, so it is retried within the probe's time.
            let give_up = tokio::time::Instant::now() + timeout;
            loop {
                match tokio::time::timeout_at(give_up, tokio::net::TcpStream::connect(addr)).await {
                    Ok(Ok(stream)) => {
                        drop(stream);
                        return ProbeState::Open;
                    }
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                        return ProbeState::Closed;
                    }
                    Ok(Err(e))
                        if is_local_error(&e)
                            && tokio::time::Instant::now() + LOCAL_RETRY < give_up =>
                    {
                        tokio::time::sleep(LOCAL_RETRY).await;
                    }
                    _ => return ProbeState::Filtered,
                }
            }
        })
    })
}

pub fn system_reverse_lookup(timeout: Duration) -> ReverseLookup {
    Arc::new(move |ip: Ipv4Addr| {
        Box::pin(async move {
            let res = tokio::time::timeout(
                timeout,
                tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&IpAddr::V4(ip))),
            )
            .await;

            match res {
                Ok(Ok(Ok(name))) if !name.is_empty() && name != ip.to_string() => Some(name),
                _ => None,
            }
        })
    })
}

pub struct Discovery {
    allow: AllowList,
    max_rate_per_second: Option<u32>,
    pacer: Pacer,
    prober: Prober,
    lookup: ReverseLookup,
}

impl Discovery {
    pub fn new(allow: AllowList, max_rate_per_second: Option<u32>) -> Discovery {
        Self::with_parts(
            allow,
            max_rate_per_second,
            tcp_prober(PROBE_TIMEOUT),
            system_reverse_lookup(LOOKUP_TIMEOUT),
        )
    }

    pub fn with_parts(
        allow: AllowList,
        max_rate_per_second: Option<u32>,
        prober: Prober,
        lookup: ReverseLookup,
    ) -> Discovery {
        Discovery {
            allow,
            max_rate_per_second,
            pacer: Pacer::new(),
            prober,
            lookup,
        }
    }
}

struct LineBody {
    rx: tokio::sync::mpsc::Receiver<Bytes>,
}

impl hyper::body::Body for LineBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(bytes)) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn range_texts(ranges: &[(u32, u8)]) -> Vec<String> {
    ranges
        .iter()
        .map(|&(net, prefix)| format!("{}/{}", Ipv4Addr::from(net), prefix))
        .collect()
}

pub async fn handle(
    discovery: Arc<Discovery>,
    req: hyper::Request<hyper::body::Incoming>,
) -> hyper::Response<Body> {
    let start = Instant::now();

    let order = match req.into_body().collect().await {
        Ok(collected) => parse_order(&collected.to_bytes()),
        Err(e) => Err(e.to_string()),
    };

    let order = match order {
        Ok(order) => order,
        Err(_) => {
            crate::audit::discovery(&DiscoveryRecord {
                order_id: None,
                ranges: vec![],
                ports: 0,
                rate_per_second: None,
                probes: 0,
                open: 0,
                closed: 0,
                duration_ms: start.elapsed().as_millis() as u64,
                result: "bad_order".to_string(),
            });
            let mut res = empty(StatusCode::BAD_REQUEST);
            res.headers_mut().insert(
                REFUSAL_HEADER,
                hyper::header::HeaderValue::from_static("bad_order"),
            );
            return res;
        }
    };

    handle_order(discovery, order, start)
}

fn handle_order(discovery: Arc<Discovery>, order: Order, start: Instant) -> hyper::Response<Body> {
    let original_order = &order;
    let (order, skipped) = narrow_to_allowed(&order, &discovery.allow);
    let effective = match discovery.max_rate_per_second {
        Some(max) => order.rate_per_second.min(max as f64),
        None => order.rate_per_second,
    };

    if order.ranges.is_empty() || order.ports.is_empty() {
        crate::audit::discovery(&DiscoveryRecord {
            order_id: Some(order.order_id),
            ranges: range_texts(&original_order.ranges),
            ports: original_order.ports.len(),
            rate_per_second: Some(effective),
            probes: 0,
            open: 0,
            closed: 0,
            duration_ms: start.elapsed().as_millis() as u64,
            result: "not_allowed".to_string(),
        });
        let mut res = empty(StatusCode::FORBIDDEN);
        res.headers_mut().insert(
            REFUSAL_HEADER,
            hyper::header::HeaderValue::from_static("not_allowed"),
        );
        return res;
    }

    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(64);
    tokio::spawn(async move {
        if !skipped.ranges.is_empty() || !skipped.ports.is_empty() {
            let skipped_line = SkippedLine {
                skipped: SkippedBody {
                    order_id: &order.order_id,
                    ranges: range_texts(&skipped.ranges),
                    ports: skipped.ports,
                },
            };
            let _ = tx.send(serialize_line(&skipped_line)).await;
        }
        let summary = run_order(
            &order,
            effective,
            &discovery.pacer,
            &discovery.prober,
            &discovery.lookup,
            &tx,
        )
        .await;
        crate::audit::discovery(&DiscoveryRecord {
            order_id: Some(order.order_id),
            ranges: range_texts(&order.ranges),
            ports: order.ports.len(),
            rate_per_second: Some(effective),
            probes: summary.probes,
            open: summary.open,
            closed: summary.closed,
            duration_ms: start.elapsed().as_millis() as u64,
            result: summary.result.to_string(),
        });
        drop(tx);
    });

    let mut res = hyper::Response::new(LineBody { rx }.boxed());
    *res.status_mut() = StatusCode::OK;
    res.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/x-ndjson"),
    );
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn test_is_local_error() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::AddrNotAvailable,
            ErrorKind::OutOfMemory,
            ErrorKind::Other,
        ] {
            assert!(is_local_error(&Error::from(kind)), "{kind:?}");
        }
        // EMFILE: too many open files.
        #[cfg(unix)]
        assert!(is_local_error(&Error::from_raw_os_error(24)));
        for kind in [
            ErrorKind::ConnectionRefused,
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkUnreachable,
            ErrorKind::TimedOut,
            ErrorKind::PermissionDenied,
        ] {
            assert!(!is_local_error(&Error::from(kind)), "{kind:?}");
        }
    }

    #[test]
    fn test_narrow_to_allowed() {
        let allow = AllowList::parse(
            &["10.0.0.0/24".to_string()],
            Some(&["80".to_string(), "443".to_string()]),
        )
        .expect("valid allow-list");
        let allowed_range = (u32::from(Ipv4Addr::new(10, 0, 0, 0)), 28);
        let refused_range = (u32::from(Ipv4Addr::new(10, 1, 0, 0)), 28);
        let order = Order {
            order_id: "o-allow".to_string(),
            ranges: vec![allowed_range, refused_range],
            ports: vec![22, 80, 443],
            rate_per_second: 1000.0,
            concurrency: 4,
            deadline: UNIX_EPOCH + Duration::from_secs(4_102_444_800),
        };
        let allowed_order = Order {
            ranges: vec![allowed_range],
            ports: vec![80, 443],
            ..order.clone()
        };
        let (narrowed, skipped) = narrow_to_allowed(&order, &allow);
        assert_eq!(narrowed, allowed_order);
        assert_eq!(
            skipped,
            Skipped {
                ranges: vec![refused_range],
                ports: vec![22],
            }
        );
        assert_eq!(
            narrow_to_allowed(&allowed_order, &allow),
            (allowed_order, Skipped::default())
        );

        let refused_order = Order {
            ranges: vec![(allowed_range.0, 23)],
            ports: vec![22],
            ..order
        };
        let (narrowed, skipped) = narrow_to_allowed(&refused_order, &allow);
        assert!(narrowed.ranges.is_empty());
        assert!(narrowed.ports.is_empty());
        assert_eq!(skipped.ranges, refused_order.ranges);
        assert_eq!(skipped.ports, refused_order.ports);
    }

    #[tokio::test(start_paused = true)]
    async fn test_handle_order_allow_list() {
        let cases = [
            (
                &[22, 3000][..],
                StatusCode::OK,
                Some(serde_json::json!({
                    "skipped": {"orderId": "o-allow", "ranges": [], "ports": [22]}
                })),
            ),
            (&[22][..], StatusCode::FORBIDDEN, None),
            (&[3000][..], StatusCode::OK, None),
        ];
        let addr = Ipv4Addr::new(10, 0, 0, 1);
        for (requested_ports, status, skipped_line) in cases {
            let allow = AllowList::parse(&["10.0.0.0/24".to_string()], Some(&["3000".to_string()]))
                .expect("valid allow-list");
            let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
            let recorded_clone = Arc::clone(&recorded);
            let prober: Prober = Arc::new(move |addr| {
                recorded_clone.lock().expect("lock").push(addr);
                Box::pin(async { ProbeState::Open })
            });
            let lookup: ReverseLookup = Arc::new(|_| Box::pin(async { None }));
            let discovery = Arc::new(Discovery::with_parts(allow, None, prober, lookup));
            let order = Order {
                order_id: "o-allow".to_string(),
                ranges: vec![(u32::from(addr), 32)],
                ports: requested_ports.to_vec(),
                rate_per_second: 1000.0,
                concurrency: 1,
                deadline: UNIX_EPOCH + Duration::from_secs(4_102_444_800),
            };

            let response = handle_order(discovery, order, Instant::now());
            assert_eq!(response.status(), status, "ports: {requested_ports:?}");
            if status == StatusCode::FORBIDDEN {
                assert_eq!(response.headers()[REFUSAL_HEADER], "not_allowed");
                assert!(recorded.lock().expect("lock").is_empty());
                continue;
            }

            let bytes = response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes();
            let mut lines = std::str::from_utf8(&bytes)
                .expect("UTF-8 body")
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("NDJSON line"));
            if let Some(skipped_line) = skipped_line {
                assert_eq!(lines.next(), Some(skipped_line));
            }
            assert_eq!(
                lines.next(),
                Some(serde_json::json!({"host": "10.0.0.1", "port": 3000, "state": "open"}))
            );
            let summary = lines.next().expect("summary line");
            assert_eq!(summary["summary"]["orderId"], "o-allow");
            assert_eq!(summary["summary"]["probes"], 1);
            assert!(lines.next().is_none());
            assert_eq!(
                recorded.lock().expect("lock").as_slice(),
                &[SocketAddrV4::new(addr, 3000)]
            );
        }
    }

    #[test]
    fn test_parse_rfc3339_utc_valid() {
        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(UNIX_EPOCH));
        assert_eq!(
            parse_rfc3339_utc("2026-11-24T12:00:00Z"),
            Some(UNIX_EPOCH + Duration::from_secs(1_795_521_600))
        );
        assert_eq!(
            parse_rfc3339_utc("2000-02-29T00:00:00.5Z"),
            Some(UNIX_EPOCH + Duration::new(951_782_400, 500_000_000))
        );
        assert_eq!(
            parse_rfc3339_utc("2024-12-31t23:59:59z"),
            Some(UNIX_EPOCH + Duration::from_secs(1_735_689_599))
        );
    }

    #[test]
    fn test_parse_rfc3339_utc_invalid() {
        let invalid_cases = [
            "2026-02-30T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2026-11-24 12:00:00Z",
            "2026-11-24T12:00:00+00:00",
            "2026-11-24T12:00:00",
            "2026-11-24T24:00:00Z",
            "2026-11-24T12:60:00Z",
            "2026-11-24T12:00:00.Z",
            "2026-11-24T12:00:00Zx",
            "",
        ];
        for case in invalid_cases {
            assert_eq!(
                parse_rfc3339_utc(case),
                None,
                "expected None for input: {case:?}"
            );
        }
    }

    #[test]
    fn test_parse_order_valid() {
        let body = br#"{"orderId":"o-1","ranges":["10.20.0.5/24","127.0.0.1/32"],"ports":[22,80,443],"ratePerSecond":4,"concurrency":8,"deadline":"2026-11-24T12:00:00Z","extra":true}"#;
        let order = parse_order(body).expect("valid body must parse");
        let expected = Order {
            order_id: "o-1".to_string(),
            ranges: vec![
                (u32::from(Ipv4Addr::new(10, 20, 0, 0)), 24),
                (u32::from(Ipv4Addr::new(127, 0, 0, 1)), 32),
            ],
            ports: vec![22, 80, 443],
            rate_per_second: 4.0,
            concurrency: 8,
            deadline: UNIX_EPOCH + Duration::from_secs(1_795_521_600),
        };
        assert_eq!(order, expected);
    }

    #[test]
    fn test_parse_order_rate_per_second_float() {
        let body = br#"{"orderId":"o-1","ranges":["10.0.0.0/8"],"ports":[80],"ratePerSecond":0.5,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#;
        let order = parse_order(body).expect("body with float ratePerSecond must parse");
        assert_eq!(order.rate_per_second, 0.5);
    }

    #[test]
    fn test_parse_order_errors() {
        let error_cases: &[(&[u8], &str)] = &[
            (b"not json", "not JSON"),
            (b"[]", "a JSON array"),
            (
                br#"{"ranges":["10.0.0.0/8"],"ports":[80],"ratePerSecond":1,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "missing orderId",
            ),
            (
                br#"{"orderId":"","ranges":["10.0.0.0/8"],"ports":[80],"ratePerSecond":1,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "empty orderId",
            ),
            (
                br#"{"orderId":"o-1","ranges":[],"ports":[80],"ratePerSecond":1,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "ranges empty",
            ),
            (
                br#"{"orderId":"o-1","ranges":["10.0.0.1"],"ports":[80],"ratePerSecond":1,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "range \"10.0.0.1\"",
            ),
            (
                br#"{"orderId":"o-1","ranges":["10.0.0.1/33"],"ports":[80],"ratePerSecond":1,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "range \"10.0.0.1/33\"",
            ),
            (
                br#"{"orderId":"o-1","ranges":[" 10.0.0.0/8"],"ports":[80],"ratePerSecond":1,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "range \" 10.0.0.0/8\"",
            ),
            (
                br#"{"orderId":"o-1","ranges":["::1/128"],"ports":[80],"ratePerSecond":1,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "range \"::1/128\"",
            ),
            (
                br#"{"orderId":"o-1","ranges":["10.0.0.0/8"],"ports":[],"ratePerSecond":1,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "ports empty",
            ),
            (
                br#"{"orderId":"o-1","ranges":["10.0.0.0/8"],"ports":[0],"ratePerSecond":1,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "port 0",
            ),
            (
                br#"{"orderId":"o-1","ranges":["10.0.0.0/8"],"ports":[65536],"ratePerSecond":1,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "port 65536",
            ),
            (
                br#"{"orderId":"o-1","ranges":["10.0.0.0/8"],"ports":["80"],"ratePerSecond":1,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "port \"80\" as a string",
            ),
            (
                br#"{"orderId":"o-1","ranges":["10.0.0.0/8"],"ports":[80],"ratePerSecond":0,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "ratePerSecond 0",
            ),
            (
                br#"{"orderId":"o-1","ranges":["10.0.0.0/8"],"ports":[80],"ratePerSecond":-1,"concurrency":1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "ratePerSecond -1",
            ),
            (
                br#"{"orderId":"o-1","ranges":["10.0.0.0/8"],"ports":[80],"ratePerSecond":1,"concurrency":0,"deadline":"2026-11-24T12:00:00Z"}"#,
                "concurrency 0",
            ),
            (
                br#"{"orderId":"o-1","ranges":["10.0.0.0/8"],"ports":[80],"ratePerSecond":1,"concurrency":-1,"deadline":"2026-11-24T12:00:00Z"}"#,
                "concurrency -1",
            ),
            (
                br#"{"orderId":"o-1","ranges":["10.0.0.0/8"],"ports":[80],"ratePerSecond":1,"concurrency":1,"deadline":"tomorrow"}"#,
                "deadline \"tomorrow\"",
            ),
        ];

        for (body, description) in error_cases {
            assert!(
                parse_order(body).is_err(),
                "expected error for case: {description}"
            );
        }
    }
    #[tokio::test(start_paused = true)]
    async fn test_run_order_basic() {
        let default_deadline = UNIX_EPOCH + Duration::from_secs(4_102_444_800);
        let mut states: HashMap<SocketAddrV4, ProbeState> = HashMap::new();
        states.insert(
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 22),
            ProbeState::Open,
        );
        states.insert(
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 80),
            ProbeState::Closed,
        );
        let states = Arc::new(states);
        let prober: Prober = Arc::new(move |addr| {
            let s = match states.get(&addr) {
                Some(&st) => st,
                None => ProbeState::Filtered,
            };
            Box::pin(async move { s })
        });

        let lookup: ReverseLookup = Arc::new(|addr| {
            let name = if addr == Ipv4Addr::new(10, 0, 0, 1) {
                Some("host1.example.com".to_string())
            } else {
                None
            };
            Box::pin(async move { name })
        });

        let order = Order {
            order_id: "o-1".to_string(),
            ranges: vec![(u32::from(Ipv4Addr::new(10, 0, 0, 0)), 30)],
            ports: vec![22, 80],
            rate_per_second: 1000.0,
            concurrency: 4,
            deadline: default_deadline,
        };

        let (tx, mut rx) = tokio::sync::mpsc::channel(1024);
        let pacer = Pacer::new();
        let summary = run_order(&order, 1000.0, &pacer, &prober, &lookup, &tx).await;

        let expected_summary = Summary {
            probes: 8,
            open: 1,
            closed: 1,
            filtered: 6,
            silent_hosts: 2,
            result: "done",
        };
        assert_eq!(summary, expected_summary);

        let mut lines = Vec::new();
        while let Ok(bytes) = rx.try_recv() {
            let val: serde_json::Value =
                serde_json::from_slice(&bytes).expect("each line must be valid json");
            lines.push(val);
        }

        assert_eq!(lines.len(), 6);
        let summary_val = lines.pop().expect("must have summary line");
        assert_eq!(summary_val["summary"]["orderId"], "o-1");
        assert_eq!(summary_val["summary"]["probes"], 8);
        assert_eq!(summary_val["summary"]["open"], 1);
        assert_eq!(summary_val["summary"]["closed"], 1);
        assert_eq!(summary_val["summary"]["filtered"], 6);
        assert_eq!(summary_val["summary"]["silentHosts"], 2);
        assert_eq!(summary_val["summary"]["result"], "done");

        for line in &lines {
            let host = line["host"].as_str().expect("host field must be string");
            assert_ne!(host, "10.0.0.0");
            assert_ne!(host, "10.0.0.3");
        }

        let has_10_0_0_2_22 = lines
            .iter()
            .any(|l| l["host"] == "10.0.0.2" && l["port"] == 22 && l["state"] == "filtered");
        assert!(has_10_0_0_2_22);

        let actual_set: std::collections::HashSet<serde_json::Value> = lines.into_iter().collect();
        let expected_set: std::collections::HashSet<serde_json::Value> = [
            serde_json::json!({"host":"10.0.0.1","port":22,"state":"open"}),
            serde_json::json!({"host":"10.0.0.1","port":80,"state":"filtered"}),
            serde_json::json!({"host":"10.0.0.2","port":22,"state":"filtered"}),
            serde_json::json!({"host":"10.0.0.2","port":80,"state":"closed"}),
            serde_json::json!({"host":"10.0.0.1","name":"host1.example.com"}),
        ]
        .into_iter()
        .collect();
        assert_eq!(actual_set, expected_set);
    }

    #[tokio::test(start_paused = true)]
    async fn test_run_order_concurrency_1() {
        let default_deadline = UNIX_EPOCH + Duration::from_secs(4_102_444_800);
        let mut states: HashMap<SocketAddrV4, ProbeState> = HashMap::new();
        states.insert(
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 22),
            ProbeState::Open,
        );
        states.insert(
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 80),
            ProbeState::Closed,
        );
        let states = Arc::new(states);
        let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded_clone = Arc::clone(&recorded);

        let prober: Prober = Arc::new(move |addr| {
            recorded_clone.lock().expect("lock").push(addr);
            let s = match states.get(&addr) {
                Some(&st) => st,
                None => ProbeState::Filtered,
            };
            Box::pin(async move { s })
        });

        let lookup: ReverseLookup = Arc::new(|addr| {
            let name = if addr == Ipv4Addr::new(10, 0, 0, 1) {
                Some("host1.example.com".to_string())
            } else {
                None
            };
            Box::pin(async move { name })
        });

        let order = Order {
            order_id: "o-c1".to_string(),
            ranges: vec![(u32::from(Ipv4Addr::new(10, 0, 0, 0)), 30)],
            ports: vec![22, 80],
            rate_per_second: 1000.0,
            concurrency: 1,
            deadline: default_deadline,
        };

        let (tx, mut rx) = tokio::sync::mpsc::channel(1024);
        let pacer = Pacer::new();
        let summary = run_order(&order, 1000.0, &pacer, &prober, &lookup, &tx).await;
        assert_eq!(summary.result, "done");

        let expected_calls = vec![
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 0), 22),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 0), 80),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 22),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 80),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 22),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 80),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 3), 22),
            SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 3), 80),
        ];
        let actual_calls = recorded.lock().expect("lock").clone();
        assert_eq!(actual_calls, expected_calls);

        let mut lines = Vec::new();
        while let Ok(bytes) = rx.try_recv() {
            let val: serde_json::Value =
                serde_json::from_slice(&bytes).expect("each line must be valid json");
            lines.push(val);
        }

        let lines_for_10_0_0_2: Vec<&serde_json::Value> =
            lines.iter().filter(|l| l["host"] == "10.0.0.2").collect();
        assert_eq!(lines_for_10_0_0_2.len(), 2);
        assert_eq!(lines_for_10_0_0_2[0]["port"], 80);
        assert_eq!(lines_for_10_0_0_2[0]["state"], "closed");
        assert_eq!(lines_for_10_0_0_2[1]["port"], 22);
        assert_eq!(lines_for_10_0_0_2[1]["state"], "filtered");
    }

    #[tokio::test(start_paused = true)]
    async fn test_run_order_deadline_past() {
        let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded_clone = Arc::clone(&recorded);
        let prober: Prober = Arc::new(move |addr| {
            recorded_clone.lock().expect("lock").push(addr);
            Box::pin(async { ProbeState::Filtered })
        });
        let lookup: ReverseLookup = Arc::new(|_| Box::pin(async { None }));

        let order = Order {
            order_id: "o-past".to_string(),
            ranges: vec![(u32::from(Ipv4Addr::new(10, 0, 0, 0)), 30)],
            ports: vec![22, 80],
            rate_per_second: 1000.0,
            concurrency: 4,
            deadline: UNIX_EPOCH + Duration::from_secs(1),
        };

        let (tx, _rx) = tokio::sync::mpsc::channel(1024);
        let pacer = Pacer::new();
        let summary = run_order(&order, 1000.0, &pacer, &prober, &lookup, &tx).await;

        assert_eq!(summary.result, "deadline");
        assert_eq!(summary.probes, 0);
        assert!(recorded.lock().expect("lock").is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn test_run_order_receiver_dropped() {
        let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded_clone = Arc::clone(&recorded);
        let prober: Prober = Arc::new(move |addr| {
            recorded_clone.lock().expect("lock").push(addr);
            Box::pin(async { ProbeState::Filtered })
        });
        let lookup: ReverseLookup = Arc::new(|_| Box::pin(async { None }));

        let default_deadline = UNIX_EPOCH + Duration::from_secs(4_102_444_800);
        let order = Order {
            order_id: "o-dropped".to_string(),
            ranges: vec![(u32::from(Ipv4Addr::new(10, 0, 0, 0)), 30)],
            ports: vec![22, 80],
            rate_per_second: 1000.0,
            concurrency: 4,
            deadline: default_deadline,
        };

        let (tx, rx) = tokio::sync::mpsc::channel(1024);
        drop(rx);
        let pacer = Pacer::new();
        let summary = run_order(&order, 1000.0, &pacer, &prober, &lookup, &tx).await;

        assert_eq!(summary.result, "cancelled");
        assert!(recorded.lock().expect("lock").len() <= 1);
    }

    #[tokio::test(start_paused = true)]
    async fn test_run_order_pacing() {
        let default_deadline = UNIX_EPOCH + Duration::from_secs(4_102_444_800);
        let starts = Arc::new(std::sync::Mutex::new(Vec::new()));
        let starts_clone = Arc::clone(&starts);
        let prober: Prober = Arc::new(move |_addr| {
            starts_clone
                .lock()
                .expect("lock")
                .push(tokio::time::Instant::now());
            Box::pin(async { ProbeState::Filtered })
        });
        let lookup: ReverseLookup = Arc::new(|_| Box::pin(async { None }));

        let order = Order {
            order_id: "o-pace".to_string(),
            ranges: vec![(u32::from(Ipv4Addr::new(10, 0, 0, 0)), 29)],
            ports: vec![1],
            rate_per_second: 4.0,
            concurrency: 8,
            deadline: default_deadline,
        };

        let (tx, _rx) = tokio::sync::mpsc::channel(1024);
        let pacer = Pacer::new();
        let summary = run_order(&order, 4.0, &pacer, &prober, &lookup, &tx).await;
        assert_eq!(summary.result, "done");

        let recorded = starts.lock().expect("lock").clone();
        assert_eq!(recorded.len(), 8);

        for &t_i in &recorded {
            let window_end = t_i + Duration::from_secs(1);
            let count = recorded
                .iter()
                .filter(|&&t| t >= t_i && t < window_end)
                .count();
            assert!(
                count <= 4,
                "for t_i={:?}, count in window was {}",
                t_i,
                count
            );
        }
        assert!(recorded[recorded.len() - 1] - recorded[0] >= Duration::from_millis(1750));
    }

    #[tokio::test(start_paused = true)]
    async fn test_run_order_pending_prober_deadline() {
        let prober: Prober = Arc::new(|_addr| Box::pin(std::future::pending()));
        let lookup: ReverseLookup = Arc::new(|_| Box::pin(async { None }));

        let order = Order {
            order_id: "o-pending".to_string(),
            ranges: vec![(u32::from(Ipv4Addr::new(10, 0, 0, 0)), 30)],
            ports: vec![22, 80],
            rate_per_second: 1000.0,
            concurrency: 4,
            deadline: SystemTime::now() + Duration::from_secs(2),
        };

        let (tx, _rx) = tokio::sync::mpsc::channel(1024);
        let pacer = Pacer::new();
        let summary = run_order(&order, 1000.0, &pacer, &prober, &lookup, &tx).await;

        assert_eq!(summary.result, "deadline");
        assert_eq!(summary.probes, 0);
        assert_eq!(summary.silent_hosts, 0);
    }
}

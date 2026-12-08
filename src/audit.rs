use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionRecord {
    pub address: Option<Ipv4Addr>,
    pub port: u16,
    pub name: Option<String>,
    pub result: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub duration_ms: u64,
    pub queued_ms: u64,
}

pub fn connection_fields(rec: &ConnectionRecord) -> Vec<(&'static str, serde_json::Value)> {
    let mut fields = Vec::with_capacity(8);

    if let Some(addr) = rec.address {
        fields.push(("address", serde_json::Value::String(addr.to_string())));
    }
    fields.push(("port", serde_json::Value::from(rec.port)));
    if let Some(ref name) = rec.name {
        fields.push(("name", serde_json::Value::String(name.clone())));
    }
    fields.push(("result", serde_json::Value::String(rec.result.clone())));
    fields.push(("bytes_in", serde_json::Value::from(rec.bytes_in)));
    fields.push(("bytes_out", serde_json::Value::from(rec.bytes_out)));
    fields.push(("duration_ms", serde_json::Value::from(rec.duration_ms)));
    if rec.queued_ms > 0 {
        fields.push(("queued_ms", serde_json::Value::from(rec.queued_ms)));
    }

    fields
}

pub fn connection(rec: &ConnectionRecord) {
    crate::log::emit("connection", &connection_fields(rec));
}

/// Written when a relayed connection is established; `connection` follows when it ends.
pub fn connection_open(address: Ipv4Addr, port: u16, name: Option<&str>) {
    let mut fields = vec![
        ("address", serde_json::Value::String(address.to_string())),
        ("port", serde_json::Value::from(port)),
    ];
    if let Some(name) = name {
        fields.push(("name", serde_json::Value::String(name.to_string())));
    }
    crate::log::emit("connection_open", &fields);
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiscoveryRecord {
    pub order_id: Option<String>,
    pub ranges: Vec<String>,
    pub ports: usize,
    pub rate_per_second: Option<f64>,
    pub probes: u64,
    pub open: u64,
    pub closed: u64,
    pub duration_ms: u64,
    pub result: String,
}

pub fn discovery_fields(rec: &DiscoveryRecord) -> Vec<(&'static str, serde_json::Value)> {
    let mut fields = Vec::with_capacity(9);

    if let Some(ref order_id) = rec.order_id {
        fields.push(("orderId", serde_json::Value::String(order_id.clone())));
    }
    fields.push(("ranges", serde_json::Value::from(rec.ranges.clone())));
    fields.push(("ports", serde_json::Value::from(rec.ports)));
    if let Some(rate) = rec.rate_per_second {
        fields.push(("rate_per_second", serde_json::Value::from(rate)));
    }
    fields.push(("probes", serde_json::Value::from(rec.probes)));
    fields.push(("open", serde_json::Value::from(rec.open)));
    fields.push(("closed", serde_json::Value::from(rec.closed)));
    fields.push(("duration_ms", serde_json::Value::from(rec.duration_ms)));
    fields.push(("result", serde_json::Value::String(rec.result.clone())));

    fields
}

pub fn discovery(rec: &DiscoveryRecord) {
    crate::log::emit("discovery", &discovery_fields(rec));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    #[test]
    fn full_record_fields_order_and_values() {
        let rec = ConnectionRecord {
            address: Some(Ipv4Addr::new(192, 168, 1, 10)),
            port: 8080,
            name: Some("example.com".to_string()),
            result: "ok".to_string(),
            bytes_in: 1024,
            bytes_out: 2048,
            duration_ms: 150,
            queued_ms: 0,
        };

        let fields = connection_fields(&rec);
        let keys: Vec<&str> = fields.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            keys,
            vec![
                "address",
                "port",
                "name",
                "result",
                "bytes_in",
                "bytes_out",
                "duration_ms"
            ]
        );

        assert_eq!(fields[0].1, serde_json::json!("192.168.1.10"));
        assert_eq!(fields[1].1, serde_json::json!(8080));
        assert_eq!(fields[2].1, serde_json::json!("example.com"));
        assert_eq!(fields[3].1, serde_json::json!("ok"));
        assert_eq!(fields[4].1, serde_json::json!(1024));
        assert_eq!(fields[5].1, serde_json::json!(2048));
        assert_eq!(fields[6].1, serde_json::json!(150));
    }

    #[test]
    fn none_address_and_name_omits_keys() {
        let rec = ConnectionRecord {
            address: None,
            port: 443,
            name: None,
            result: "refused".to_string(),
            bytes_in: 0,
            bytes_out: 0,
            duration_ms: 5,
            queued_ms: 0,
        };

        let fields = connection_fields(&rec);
        let keys: Vec<&str> = fields.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            keys,
            vec!["port", "result", "bytes_in", "bytes_out", "duration_ms"]
        );
        assert_eq!(fields.len(), 5);
    }

    #[test]
    fn format_line_parses_json_event() {
        let rec = ConnectionRecord {
            address: Some(Ipv4Addr::new(10, 0, 0, 1)),
            port: 80,
            name: Some("proxy".to_string()),
            result: "ok".to_string(),
            bytes_in: 50,
            bytes_out: 100,
            duration_ms: 12,
            queued_ms: 0,
        };
        let fields = connection_fields(&rec);
        let line = crate::log::format_line(UNIX_EPOCH, "connection", &fields);
        let val: serde_json::Value =
            serde_json::from_str(&line).expect("format_line should parse as JSON");

        assert_eq!(val["event"], "connection");
        assert_eq!(val["address"], "10.0.0.1");
        assert_eq!(val["port"], 80);
        assert_eq!(val["name"], "proxy");
        assert_eq!(val["result"], "ok");
        assert_eq!(val["bytes_in"], 50);
        assert_eq!(val["bytes_out"], 100);
        assert_eq!(val["duration_ms"], 12);
        assert!(val.get("time").is_some());
    }

    #[test]
    fn connection_invokes_emit() {
        let rec = ConnectionRecord {
            address: None,
            port: 80,
            name: None,
            result: "ok".to_string(),
            bytes_in: 0,
            bytes_out: 0,
            duration_ms: 0,
            queued_ms: 0,
        };
        connection(&rec);
    }

    #[test]
    fn queued_ms_follows_duration_when_positive() {
        let mut rec = ConnectionRecord {
            address: None,
            port: 80,
            name: None,
            result: "ok".to_string(),
            bytes_in: 0,
            bytes_out: 0,
            duration_ms: 500,
            queued_ms: 250,
        };

        let fields = connection_fields(&rec);
        assert_eq!(
            &fields[fields.len() - 2..],
            &[
                ("duration_ms", serde_json::json!(500)),
                ("queued_ms", serde_json::json!(250)),
            ]
        );

        rec.queued_ms = 0;
        let fields = connection_fields(&rec);
        assert!(!fields.iter().any(|(key, _)| *key == "queued_ms"));
    }

    #[test]
    fn discovery_full_record_fields_order_and_values() {
        let rec = DiscoveryRecord {
            order_id: Some("order-1".to_string()),
            ranges: vec!["10.20.0.0/24".to_string()],
            ports: 80,
            rate_per_second: Some(4.0),
            probes: 100,
            open: 10,
            closed: 90,
            duration_ms: 500,
            result: "ok".to_string(),
        };

        let fields = discovery_fields(&rec);
        let keys: Vec<&str> = fields.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            keys,
            vec![
                "orderId",
                "ranges",
                "ports",
                "rate_per_second",
                "probes",
                "open",
                "closed",
                "duration_ms",
                "result"
            ]
        );

        assert_eq!(fields[0].1, serde_json::json!("order-1"));
        assert_eq!(fields[1].1, serde_json::json!(["10.20.0.0/24"]));
        assert_eq!(fields[2].1, serde_json::json!(80));
        assert_eq!(fields[3].1, serde_json::json!(4.0));
        assert_eq!(fields[4].1, serde_json::json!(100));
        assert_eq!(fields[5].1, serde_json::json!(10));
        assert_eq!(fields[6].1, serde_json::json!(90));
        assert_eq!(fields[7].1, serde_json::json!(500));
        assert_eq!(fields[8].1, serde_json::json!("ok"));

        let serialized_rate = serde_json::to_string(&fields[3].1).expect("rate serialization");
        assert_eq!(serialized_rate, "4.0");
    }

    #[test]
    fn discovery_none_order_id_and_rate_omits_keys() {
        let rec = DiscoveryRecord {
            order_id: None,
            ranges: vec![],
            ports: 443,
            rate_per_second: None,
            probes: 50,
            open: 5,
            closed: 45,
            duration_ms: 250,
            result: "complete".to_string(),
        };

        let fields = discovery_fields(&rec);
        let keys: Vec<&str> = fields.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            keys,
            vec![
                "ranges",
                "ports",
                "probes",
                "open",
                "closed",
                "duration_ms",
                "result"
            ]
        );
        assert_eq!(fields.len(), 7);
    }

    #[test]
    fn discovery_format_line_parses_json_event() {
        let rec = DiscoveryRecord {
            order_id: Some("order-99".to_string()),
            ranges: vec!["10.20.0.0/24".to_string()],
            ports: 80,
            rate_per_second: Some(4.0),
            probes: 10,
            open: 2,
            closed: 8,
            duration_ms: 100,
            result: "ok".to_string(),
        };
        let fields = discovery_fields(&rec);
        let line = crate::log::format_line(UNIX_EPOCH, "discovery", &fields);
        let val: serde_json::Value =
            serde_json::from_str(&line).expect("format_line should parse as JSON");

        assert_eq!(val["event"], "discovery");
        assert_eq!(val["orderId"], "order-99");
        assert_eq!(val["ranges"], serde_json::json!(["10.20.0.0/24"]));
        assert_eq!(val["ports"], 80);
        assert_eq!(val["rate_per_second"], serde_json::json!(4.0));
        assert_eq!(val["probes"], 10);
        assert_eq!(val["open"], 2);
        assert_eq!(val["closed"], 8);
        assert_eq!(val["duration_ms"], 100);
        assert_eq!(val["result"], "ok");
        assert!(val.get("time").is_some());
    }

    #[test]
    fn discovery_invokes_emit() {
        let rec = DiscoveryRecord {
            order_id: None,
            ranges: vec![],
            ports: 80,
            rate_per_second: None,
            probes: 0,
            open: 0,
            closed: 0,
            duration_ms: 0,
            result: "ok".to_string(),
        };
        discovery(&rec);
    }
}

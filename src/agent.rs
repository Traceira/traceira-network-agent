use std::sync::Arc;

pub async fn run(
    config: crate::config::Config,
    tls: std::sync::Arc<rustls::ClientConfig>,
    stop: tokio::sync::watch::Receiver<bool>,
) {
    let ranges: Vec<serde_json::Value> = config
        .allow
        .ranges_text()
        .into_iter()
        .map(serde_json::Value::from)
        .collect();
    let mut start_fields = vec![
        (
            "version",
            serde_json::Value::from(env!("CARGO_PKG_VERSION")),
        ),
        ("gateway", serde_json::Value::from(config.gateway.as_str())),
        ("allow", serde_json::Value::Array(ranges)),
        ("ports", serde_json::Value::from(config.allow.ports_text())),
    ];
    if let Some(ref proxy) = config.proxy {
        start_fields.push(("proxy", serde_json::Value::from(proxy.as_str())));
    }
    if let Some(max_rate) = config.max_rate_per_second {
        start_fields.push(("max_rate_per_second", serde_json::Value::from(max_rate)));
    }
    crate::log::emit("start", &start_fields);
    if config.allow.allows_every_address() {
        crate::log::emit(
            "allow_all",
            &[(
                "message",
                serde_json::Value::from("the allow-list permits every IPv4 address"),
            )],
        );
    }

    let relay = Arc::new(crate::relay::Relay::new(
        config.allow.clone(),
        config.max_rate_per_second,
    ));
    let discovery = Arc::new(crate::discover::Discovery::new(
        config.allow.clone(),
        config.max_rate_per_second,
    ));
    crate::link::run(
        Arc::new(config),
        tls,
        move |stream, stop| crate::session::serve(stream, stop, relay.clone(), discovery.clone()),
        stop,
    )
    .await;

    crate::log::emit("stop", &[]);
}

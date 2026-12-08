use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, PartialEq)]
pub struct Config {
    pub gateway: String,
    pub agent_id: String,
    pub token: String,
    pub allow: crate::allow::AllowList,
    pub proxy: Option<String>,
    pub max_rate_per_second: Option<u32>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("gateway", &self.gateway)
            .field("agent_id", &self.agent_id)
            .field("token", &"<redacted>")
            .field("allow", &self.allow)
            .field("proxy", &self.proxy)
            .field("max_rate_per_second", &self.max_rate_per_second)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ConfigError {}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum PortItem {
    Int(u32),
    Str(String),
}

impl PortItem {
    fn into_string(self) -> String {
        match self {
            Self::Int(i) => i.to_string(),
            Self::Str(s) => s,
        }
    }
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    gateway: Option<String>,
    agent_id: Option<String>,
    token_file: Option<PathBuf>,
    allow: Option<Vec<String>>,
    allow_ports: Option<Vec<PortItem>>,
    proxy: Option<String>,
    max_rate_per_second: Option<u32>,
}

pub fn default_path() -> PathBuf {
    if cfg!(windows) {
        let program_data = match std::env::var("ProgramData") {
            Ok(val) if !val.trim().is_empty() => val,
            _ => "C:\\ProgramData".to_string(),
        };
        PathBuf::from(program_data)
            .join("TraceiraAgent")
            .join("config.toml")
    } else {
        PathBuf::from("/etc/traceira-agent/config.toml")
    }
}

fn split_env_list(val: &str) -> Vec<String> {
    val.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn validate_host_port(val: &str) -> bool {
    let Some((host, port_str)) = val.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c == '/') {
        return false;
    }
    match port_str.parse::<u16>() {
        Ok(port) => port >= 1,
        Err(_) => false,
    }
}

impl Config {
    pub fn load(
        path: Option<&Path>,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Config, ConfigError> {
        let toml_text = match path {
            Some(p) => fs::read_to_string(p)
                .map_err(|e| ConfigError(format!("config: cannot read {}: {}", p.display(), e)))?,
            None => {
                let default_p = default_path();
                match fs::read_to_string(&default_p) {
                    Ok(text) => text,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                    Err(e) => {
                        return Err(ConfigError(format!(
                            "config: cannot read {}: {}",
                            default_p.display(),
                            e
                        )));
                    }
                }
            }
        };

        Self::parse_and_validate(&toml_text, env)
    }

    fn parse_and_validate(
        toml_text: &str,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Config, ConfigError> {
        let file_cfg: FileConfig = toml::from_str(toml_text)
            .map_err(|e| ConfigError(format!("config: {}", e.message())))?;

        let get_env = |name: &str| -> Option<String> {
            env(name).and_then(|val| {
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            })
        };

        // 1. Gateway
        let gateway = match get_env("TRACEIRA_AGENT_GATEWAY") {
            Some(v) => v,
            None => match file_cfg.gateway.as_deref().map(str::trim) {
                Some(v) if !v.is_empty() => v.to_string(),
                _ => return Err(ConfigError("gateway: missing".to_string())),
            },
        };
        if !validate_host_port(&gateway) {
            return Err(ConfigError(format!(
                "gateway: expected host:port, got {gateway}"
            )));
        }

        // 2. Agent ID
        let agent_id = match get_env("TRACEIRA_AGENT_ID") {
            Some(v) => v,
            None => match file_cfg.agent_id.as_deref().map(str::trim) {
                Some(v) if !v.is_empty() => v.to_string(),
                _ => return Err(ConfigError("agent_id: missing".to_string())),
            },
        };
        if !agent_id.chars().all(|c| c.is_ascii_graphic()) {
            return Err(ConfigError(
                "agent_id: must be printable ASCII without spaces".to_string(),
            ));
        }

        // 3. Token
        let token = if let Some(env_token) = get_env("TRACEIRA_AGENT_TOKEN") {
            env_token
        } else if let Some(token_file) = file_cfg.token_file {
            let content = fs::read_to_string(&token_file).map_err(|e| {
                ConfigError(format!(
                    "token: cannot read token_file {}: {}",
                    token_file.display(),
                    e
                ))
            })?;
            let trimmed = content.trim().to_string();
            if trimmed.is_empty() {
                return Err(ConfigError(format!(
                    "token: token_file {} is empty",
                    token_file.display()
                )));
            }
            trimmed
        } else {
            return Err(ConfigError(
                "token: missing (set token_file or TRACEIRA_AGENT_TOKEN)".to_string(),
            ));
        };
        if !token.chars().all(|c| c.is_ascii_graphic()) {
            return Err(ConfigError(
                "token: must be printable ASCII without spaces".to_string(),
            ));
        }

        // 4. Allow
        let allow_vec = match get_env("TRACEIRA_AGENT_ALLOW") {
            Some(v) => split_env_list(&v),
            None => match file_cfg.allow {
                Some(v) => v.into_iter().map(|s| s.trim().to_string()).collect(),
                None => return Err(ConfigError("allow: missing".to_string())),
            },
        };

        let allow_ports_vec = match get_env("TRACEIRA_AGENT_ALLOW_PORTS") {
            Some(v) => Some(split_env_list(&v)),
            None => file_cfg.allow_ports.map(|v| {
                v.into_iter()
                    .map(|item| item.into_string().trim().to_string())
                    .collect()
            }),
        };

        let allow = crate::allow::AllowList::parse(&allow_vec, allow_ports_vec.as_deref())
            .map_err(ConfigError)?;

        // 5. Proxy
        let proxy = match get_env("TRACEIRA_AGENT_PROXY") {
            Some(v) => Some(v),
            None => match file_cfg.proxy.as_deref().map(str::trim) {
                Some(v) if !v.is_empty() => Some(v.to_string()),
                _ => None,
            },
        };
        if let Some(ref p) = proxy
            && !validate_host_port(p)
        {
            return Err(ConfigError(format!("proxy: expected host:port, got {p}")));
        }

        // 6. Max rate per second
        let max_rate_per_second = match get_env("TRACEIRA_AGENT_MAX_RATE") {
            Some(v) => {
                let parsed: u32 = v.parse().map_err(|_| {
                    ConfigError(
                        "max_rate_per_second: must be a whole number of at least 1".to_string(),
                    )
                })?;
                if parsed < 1 {
                    return Err(ConfigError(
                        "max_rate_per_second: must be a whole number of at least 1".to_string(),
                    ));
                }
                Some(parsed)
            }
            None => match file_cfg.max_rate_per_second {
                Some(0) => {
                    return Err(ConfigError(
                        "max_rate_per_second: must be a whole number of at least 1".to_string(),
                    ));
                }
                Some(v) => Some(v),
                None => None,
            },
        };

        Ok(Config {
            gateway,
            agent_id,
            token,
            allow,
            proxy,
            max_rate_per_second,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn make_env(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + use<> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    fn test_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("traceira_test_{}_{}", std::process::id(), name));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");
        dir
    }

    #[test]
    fn test_complete_valid_file_loads() {
        let dir = test_dir("valid_file");
        let token_path = dir.join("token.txt");
        fs::write(&token_path, "secret-token-123\n").expect("write token");

        let config_path = dir.join("config.toml");
        let toml_content = format!(
            r#"
gateway = "127.0.0.1:8080"
agent_id = "agent-007"
token_file = '{}'
allow = ["10.0.0.0/8", "192.168.1.1"]
allow_ports = [443, "8000-8100"]
proxy = "proxy.corp.example:3128"
max_rate_per_second = 100
"#,
            token_path.display()
        );
        fs::write(&config_path, toml_content).expect("write config");

        let env = make_env(&[]);
        let config = Config::load(Some(&config_path), &env).expect("load config");

        assert_eq!(config.gateway, "127.0.0.1:8080");
        assert_eq!(config.agent_id, "agent-007");
        assert_eq!(config.token, "secret-token-123");
        assert_eq!(config.proxy.as_deref(), Some("proxy.corp.example:3128"));
        assert_eq!(config.max_rate_per_second, Some(100));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_env_variables_override_each_file_setting() {
        let dir = test_dir("env_override");
        let file_token_path = dir.join("file_token.txt");
        fs::write(&file_token_path, "file-token").expect("write token");

        let config_path = dir.join("config.toml");
        let toml_content = format!(
            r#"
gateway = "127.0.0.1:8080"
agent_id = "agent-file"
token_file = '{}'
allow = ["10.0.0.0/8"]
allow_ports = [80]
proxy = "proxy-file.example:8080"
max_rate_per_second = 50
"#,
            file_token_path.display()
        );
        fs::write(&config_path, toml_content).expect("write config");

        let env = make_env(&[
            ("TRACEIRA_AGENT_GATEWAY", "gw-env.example:9090"),
            ("TRACEIRA_AGENT_ID", "agent-env"),
            ("TRACEIRA_AGENT_TOKEN", "env-token-xyz"),
            ("TRACEIRA_AGENT_ALLOW", " 172.16.0.0/12 , 192.168.0.0/16 "),
            ("TRACEIRA_AGENT_ALLOW_PORTS", " 443 , 9000-9100 "),
            ("TRACEIRA_AGENT_PROXY", "proxy-env.example:8888"),
            ("TRACEIRA_AGENT_MAX_RATE", "200"),
        ]);
        let config = Config::load(Some(&config_path), &env).expect("load config");

        assert_eq!(config.gateway, "gw-env.example:9090");
        assert_eq!(config.agent_id, "agent-env");
        assert_eq!(config.token, "env-token-xyz");
        assert_eq!(config.proxy.as_deref(), Some("proxy-env.example:8888"));
        assert_eq!(config.max_rate_per_second, Some(200));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_token_env_wins_over_missing_token_file() {
        let dir = test_dir("token_env_wins");
        let missing_token_path = dir.join("nonexistent_token.txt");

        let config_path = dir.join("config.toml");
        let toml_content = format!(
            r#"
gateway = "127.0.0.1:8080"
agent_id = "agent-1"
token_file = '{}'
allow = ["10.0.0.0/8"]
"#,
            missing_token_path.display()
        );
        fs::write(&config_path, toml_content).expect("write config");

        let env = make_env(&[("TRACEIRA_AGENT_TOKEN", "my-env-token")]);
        let config = Config::load(Some(&config_path), &env).expect("load config");
        assert_eq!(config.token, "my-env-token");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_empty_env_var_counts_as_not_set() {
        let dir = test_dir("empty_env_var");
        let token_path = dir.join("token.txt");
        fs::write(&token_path, "file-token").expect("write token");

        let config_path = dir.join("config.toml");
        let toml_content = format!(
            r#"
gateway = "gw-file.example:8080"
agent_id = "file-agent"
token_file = '{}'
allow = ["10.0.0.0/8"]
proxy = "proxy-file.example:3128"
max_rate_per_second = 42
"#,
            token_path.display()
        );
        fs::write(&config_path, toml_content).expect("write config");

        let env = make_env(&[
            ("TRACEIRA_AGENT_GATEWAY", "   "),
            ("TRACEIRA_AGENT_ID", ""),
            ("TRACEIRA_AGENT_TOKEN", "  "),
            ("TRACEIRA_AGENT_ALLOW", "   "),
            ("TRACEIRA_AGENT_ALLOW_PORTS", ""),
            ("TRACEIRA_AGENT_PROXY", "   "),
            ("TRACEIRA_AGENT_MAX_RATE", "  "),
        ]);
        let config = Config::load(Some(&config_path), &env).expect("load config");

        assert_eq!(config.gateway, "gw-file.example:8080");
        assert_eq!(config.agent_id, "file-agent");
        assert_eq!(config.token, "file-token");
        assert_eq!(config.proxy.as_deref(), Some("proxy-file.example:3128"));
        assert_eq!(config.max_rate_per_second, Some(42));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_explicit_missing_path_error() {
        let dir = test_dir("missing_path");
        let missing = dir.join("missing.toml");
        let env = make_env(&[]);
        let err = Config::load(Some(&missing), &env).expect_err("should fail");
        assert!(
            err.0
                .starts_with(&format!("config: cannot read {}:", missing.display())),
            "unexpected error message: {}",
            err.0
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_default_path_missing_treated_as_empty_file() {
        // Test parsing helper with empty text
        let env = make_env(&[]);
        let err = Config::parse_and_validate("", &env).expect_err("empty config missing gateway");
        assert_eq!(err.0, "gateway: missing");
    }

    #[test]
    fn test_unknown_key_in_file_is_error() {
        let env = make_env(&[]);
        let err = Config::parse_and_validate("unknown_field = 123", &env).expect_err("should fail");
        assert!(
            err.0.starts_with("config: "),
            "unexpected error message: {}",
            err.0
        );
    }

    #[test]
    fn test_validation_errors() {
        let env = make_env(&[]);

        // gateway missing
        let toml = r#"
agent_id = "agent1"
allow = ["10.0.0.0/8"]
"#;
        let err = Config::parse_and_validate(toml, &env).expect_err("gateway missing");
        assert_eq!(err.0, "gateway: missing");

        // gateway bad
        let toml = r#"
gateway = "invalid_gateway"
agent_id = "agent1"
allow = ["10.0.0.0/8"]
"#;
        let err = Config::parse_and_validate(toml, &env).expect_err("gateway bad");
        assert_eq!(err.0, "gateway: expected host:port, got invalid_gateway");

        // gateway bad host with slash
        let toml = r#"
gateway = "agent.example.net/path:80"
agent_id = "agent1"
allow = ["10.0.0.0/8"]
"#;
        let err = Config::parse_and_validate(toml, &env).expect_err("gateway bad host");
        assert_eq!(
            err.0,
            "gateway: expected host:port, got agent.example.net/path:80"
        );

        // gateway bad port 0
        let toml = r#"
gateway = "agent.example.net:0"
agent_id = "agent1"
allow = ["10.0.0.0/8"]
"#;
        let err = Config::parse_and_validate(toml, &env).expect_err("gateway bad port 0");
        assert_eq!(
            err.0,
            "gateway: expected host:port, got agent.example.net:0"
        );
        // gateway empty from file
        let toml = r#"
gateway = "  "
agent_id = "agent1"
allow = ["10.0.0.0/8"]
"#;
        let err = Config::parse_and_validate(toml, &env).expect_err("gateway empty");
        assert_eq!(err.0, "gateway: missing");

        // agent_id missing
        let toml = r#"
gateway = "agent.example.net:80"
allow = ["10.0.0.0/8"]
"#;
        let err = Config::parse_and_validate(toml, &env).expect_err("agent_id missing");
        assert_eq!(err.0, "agent_id: missing");

        // agent_id with space
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = "agent with space"
allow = ["10.0.0.0/8"]
"#;
        let err = Config::parse_and_validate(toml, &env).expect_err("agent_id space");
        assert_eq!(err.0, "agent_id: must be printable ASCII without spaces");
        // agent_id empty from file
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = ""
allow = ["10.0.0.0/8"]
"#;
        let err = Config::parse_and_validate(toml, &env).expect_err("agent_id empty");
        assert_eq!(err.0, "agent_id: missing");

        // token missing
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
allow = ["10.0.0.0/8"]
"#;
        let err = Config::parse_and_validate(toml, &env).expect_err("token missing");
        assert_eq!(
            err.0,
            "token: missing (set token_file or TRACEIRA_AGENT_TOKEN)"
        );

        // token file missing
        let dir = test_dir("token_file_missing");
        let missing_token = dir.join("no_such_token.txt");
        let toml = format!(
            r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
token_file = '{}'
allow = ["10.0.0.0/8"]
"#,
            missing_token.display()
        );
        let err = Config::parse_and_validate(&toml, &env).expect_err("token file missing");
        assert!(
            err.0.starts_with(&format!(
                "token: cannot read token_file {}:",
                missing_token.display()
            )),
            "unexpected: {}",
            err.0
        );

        // empty token file
        let empty_token = dir.join("empty_token.txt");
        fs::write(&empty_token, "   \n\t").expect("write empty token");
        let toml = format!(
            r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
token_file = '{}'
allow = ["10.0.0.0/8"]
"#,
            empty_token.display()
        );
        let err = Config::parse_and_validate(&toml, &env).expect_err("token file empty");
        assert_eq!(
            err.0,
            format!("token: token_file {} is empty", empty_token.display())
        );

        // token with space / non-ascii-graphic
        let env_bad_token = make_env(&[("TRACEIRA_AGENT_TOKEN", "token with space")]);
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
allow = ["10.0.0.0/8"]
"#;
        let err = Config::parse_and_validate(toml, &env_bad_token).expect_err("token with space");
        assert_eq!(err.0, "token: must be printable ASCII without spaces");

        // allow missing
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
"#;
        let env_token = make_env(&[("TRACEIRA_AGENT_TOKEN", "secret-token")]);
        let err = Config::parse_and_validate(toml, &env_token).expect_err("allow missing");
        assert_eq!(err.0, "allow: missing");

        // allow empty list from file
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
allow = []
"#;
        let err = Config::parse_and_validate(toml, &env_token).expect_err("allow empty list");
        assert_eq!(err.0, "allow: empty; list at least one range");

        // bad range
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
allow = ["not-an-ip"]
"#;
        let err = Config::parse_and_validate(toml, &env_token).expect_err("bad range");
        assert_eq!(err.0, "allow: not-an-ip is not an IPv4 range (a.b.c.d/n)");

        // proxy bad
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
allow = ["10.0.0.0/8"]
proxy = "bad-proxy"
"#;
        let err = Config::parse_and_validate(toml, &env_token).expect_err("proxy bad");
        assert_eq!(err.0, "proxy: expected host:port, got bad-proxy");

        // max rate 0 from file
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
allow = ["10.0.0.0/8"]
max_rate_per_second = 0
"#;
        let err = Config::parse_and_validate(toml, &env_token).expect_err("max rate 0");
        assert_eq!(
            err.0,
            "max_rate_per_second: must be a whole number of at least 1"
        );

        // proxy empty from file loads with proxy None
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
allow = ["10.0.0.0/8"]
proxy = ""
"#;
        let config = Config::parse_and_validate(toml, &env_token).expect("proxy empty loads");
        assert_eq!(config.proxy, None);

        // max rate "abc" from env
        let env_bad_rate = make_env(&[
            ("TRACEIRA_AGENT_TOKEN", "secret-token"),
            ("TRACEIRA_AGENT_MAX_RATE", "abc"),
        ]);
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
allow = ["10.0.0.0/8"]
"#;
        let err = Config::parse_and_validate(toml, &env_bad_rate).expect_err("max rate abc");
        assert_eq!(
            err.0,
            "max_rate_per_second: must be a whole number of at least 1"
        );

        // max rate "0" from env
        let env_zero_rate = make_env(&[
            ("TRACEIRA_AGENT_TOKEN", "secret-token"),
            ("TRACEIRA_AGENT_MAX_RATE", "0"),
        ]);
        let err =
            Config::parse_and_validate(toml, &env_zero_rate).expect_err("max rate 0 from env");
        assert_eq!(
            err.0,
            "max_rate_per_second: must be a whole number of at least 1"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_token_redaction_and_leaks() {
        let secret = "tok-SECRET-123";
        let env = make_env(&[("TRACEIRA_AGENT_TOKEN", secret)]);
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
allow = ["10.0.0.0/8"]
"#;
        let config = Config::parse_and_validate(toml, &env).expect("load config");
        let debug_str = format!("{config:?}");
        assert!(
            debug_str.contains("<redacted>"),
            "expected <redacted> in debug output"
        );
        assert!(!debug_str.contains(secret), "token leaked in Debug output!");

        // Test that no validation error contains the token
        let env_bad_proxy = make_env(&[
            ("TRACEIRA_AGENT_TOKEN", secret),
            ("TRACEIRA_AGENT_PROXY", "invalid-proxy"),
        ]);
        let err = Config::parse_and_validate(toml, &env_bad_proxy).expect_err("proxy error");
        assert!(!err.0.contains(secret), "token leaked in error message!");

        let env_bad_rate = make_env(&[
            ("TRACEIRA_AGENT_TOKEN", secret),
            ("TRACEIRA_AGENT_MAX_RATE", "invalid-rate"),
        ]);
        let err = Config::parse_and_validate(toml, &env_bad_rate).expect_err("rate error");
        assert!(!err.0.contains(secret), "token leaked in error message!");

        let env_bad_allow = make_env(&[
            ("TRACEIRA_AGENT_TOKEN", secret),
            ("TRACEIRA_AGENT_ALLOW", "invalid-allow"),
        ]);
        let err = Config::parse_and_validate(toml, &env_bad_allow).expect_err("allow error");
        assert!(!err.0.contains(secret), "token leaked in error message!");
    }

    #[test]
    fn test_empty_agent_id_in_file_is_missing() {
        let env = make_env(&[("TRACEIRA_AGENT_TOKEN", "secret-token")]);
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = ""
allow = ["10.0.0.0/8"]
"#;
        let err = match Config::parse_and_validate(toml, &env) {
            Ok(_) => panic!("expected agent_id missing error"),
            Err(e) => e,
        };
        assert_eq!(err.0, "agent_id: missing");
    }

    #[test]
    fn test_whitespace_gateway_in_file_is_missing() {
        let env = make_env(&[("TRACEIRA_AGENT_TOKEN", "secret-token")]);
        let toml = r#"
gateway = "  "
agent_id = "agent1"
allow = ["10.0.0.0/8"]
"#;
        let err = match Config::parse_and_validate(toml, &env) {
            Ok(_) => panic!("expected gateway missing error"),
            Err(e) => e,
        };
        assert_eq!(err.0, "gateway: missing");
    }

    #[test]
    fn test_empty_proxy_in_file_loads_as_none() {
        let env = make_env(&[("TRACEIRA_AGENT_TOKEN", "secret-token")]);
        let toml = r#"
gateway = "agent.example.net:80"
agent_id = "agent1"
allow = ["10.0.0.0/8"]
proxy = ""
"#;
        let config = match Config::parse_and_validate(toml, &env) {
            Ok(c) => c,
            Err(e) => panic!("expected config to load with proxy None, got: {e}"),
        };
        assert_eq!(config.proxy, None);
    }
}

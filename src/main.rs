use std::env;
use std::path::PathBuf;
use std::process;
use traceira_agent::{config, link};

#[cfg(windows)]
mod service_windows;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    Run,
    Check,
    Version,
    #[cfg(windows)]
    Service,
}

fn parse_args(args: &[String]) -> Result<(Command, Option<PathBuf>), ()> {
    match args {
        [cmd] if cmd == "version" => Ok((Command::Version, None)),
        [cmd] if cmd == "run" => Ok((Command::Run, None)),
        [cmd] if cmd == "check" => Ok((Command::Check, None)),
        #[cfg(windows)]
        [cmd] if cmd == "service" => Ok((Command::Service, None)),
        [cmd, flag, path] if flag == "--config" => match cmd.as_str() {
            "run" => Ok((Command::Run, Some(PathBuf::from(path)))),
            "check" => Ok((Command::Check, Some(PathBuf::from(path)))),
            #[cfg(windows)]
            "service" => Ok((Command::Service, Some(PathBuf::from(path)))),
            _ => Err(()),
        },
        _ => Err(()),
    }
}

fn version_line(version: Option<&str>, commit: Option<&str>) -> String {
    let version = match version {
        Some(v) if !v.is_empty() => v,
        _ => env!("CARGO_PKG_VERSION"),
    };
    let commit = match commit {
        Some(c) if !c.is_empty() => c,
        _ => "unknown",
    };
    format!("{version} ({commit})")
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(sig) = sigterm.as_mut() {
                    sig.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let (cmd, config_path) = match parse_args(&args) {
        Ok(parsed) => parsed,
        Err(()) => {
            if cfg!(windows) {
                eprintln!("usage: traceira-agent <run|check|version|service> [--config <path>]");
            } else {
                eprintln!("usage: traceira-agent <run|check|version> [--config <path>]");
            }
            process::exit(2);
        }
    };

    if cmd == Command::Version {
        println!(
            "{}",
            version_line(option_env!("BUILD_VERSION"), option_env!("BUILD_COMMIT"))
        );
        process::exit(0);
    }
    #[cfg(windows)]
    if cmd == Command::Service {
        if let Err(e) = service_windows::run(config_path) {
            eprintln!("{e}");
            process::exit(1);
        }
        process::exit(0);
    }

    let config = match config::Config::load(config_path.as_deref(), &|name| env::var(name).ok()) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("traceira-agent: {e}");
            process::exit(2);
        }
    };

    let roots = match link::builtin_roots() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("traceira-agent: {e}");
            process::exit(1);
        }
    };
    let tls = link::client_config(roots);

    match cmd {
        Command::Version => unreachable!(),
        #[cfg(windows)]
        Command::Service => unreachable!(),
        Command::Check => {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(1);
                }
            };
            match rt.block_on(link::check(&config, tls)) {
                Ok(()) => {
                    println!("ok");
                    process::exit(0);
                }
                Err(e) => {
                    println!("{}: {e}", e.stage());
                    process::exit(1);
                }
            }
        }
        Command::Run => {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("{e}");
                    process::exit(1);
                }
            };
            rt.block_on(async move {
                let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
                tokio::spawn(async move {
                    wait_for_signal().await;
                    let _ = stop_tx.send(true);
                });
                traceira_agent::agent::run(config, tls, stop_rx).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_version() {
        let args = vec!["version".to_string()];
        assert_eq!(parse_args(&args), Ok((Command::Version, None)));
    }

    #[test]
    fn parse_run() {
        let args = vec!["run".to_string()];
        assert_eq!(parse_args(&args), Ok((Command::Run, None)));
    }

    #[test]
    fn parse_check_config() {
        let args = vec![
            "check".to_string(),
            "--config".to_string(),
            "x.toml".to_string(),
        ];
        assert_eq!(
            parse_args(&args),
            Ok((Command::Check, Some(PathBuf::from("x.toml"))))
        );
    }

    #[test]
    fn parse_run_config_without_path() {
        let args = vec!["run".to_string(), "--config".to_string()];
        assert_eq!(parse_args(&args), Err(()));
    }

    #[test]
    fn parse_unknown_word() {
        let args = vec!["unknown".to_string()];
        assert_eq!(parse_args(&args), Err(()));
    }

    #[test]
    fn parse_extra_argument() {
        let args = vec!["version".to_string(), "extra".to_string()];
        assert_eq!(parse_args(&args), Err(()));

        let args2 = vec![
            "run".to_string(),
            "--config".to_string(),
            "x.toml".to_string(),
            "extra".to_string(),
        ];
        assert_eq!(parse_args(&args2), Err(()));
    }

    #[test]
    fn parse_empty() {
        let args: Vec<String> = vec![];
        assert_eq!(parse_args(&args), Err(()));
    }
    #[test]
    #[cfg(windows)]
    fn parse_service() {
        let args = vec!["service".to_string()];
        assert_eq!(parse_args(&args), Ok((Command::Service, None)));

        let args_config = vec![
            "service".to_string(),
            "--config".to_string(),
            "x.toml".to_string(),
        ];
        assert_eq!(
            parse_args(&args_config),
            Ok((Command::Service, Some(PathBuf::from("x.toml"))))
        );
    }

    #[test]
    #[cfg(not(windows))]
    fn parse_service_non_windows() {
        let args = vec!["service".to_string()];
        assert_eq!(parse_args(&args), Err(()));

        let args_config = vec![
            "service".to_string(),
            "--config".to_string(),
            "x.toml".to_string(),
        ];
        assert_eq!(parse_args(&args_config), Err(()));
    }

    #[test]
    fn test_version_line() {
        assert_eq!(
            version_line(Some("0.2.0-rc1"), Some("3f2c1ab")),
            "0.2.0-rc1 (3f2c1ab)"
        );
        let expected_default = format!("{} (unknown)", env!("CARGO_PKG_VERSION"));
        assert_eq!(version_line(None, None), expected_default);
        assert_eq!(version_line(Some(""), Some("")), expected_default);
    }
}

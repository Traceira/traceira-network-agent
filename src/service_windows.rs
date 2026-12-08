//! Windows service entry point.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use windows_service::define_windows_service;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_dispatcher;

pub const SERVICE_NAME: &str = "TraceiraAgent";

static CONFIG_PATH: OnceLock<Option<PathBuf>> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

pub fn run(config_path: Option<PathBuf>) -> Result<(), String> {
    let _ = CONFIG_PATH.set(config_path);
    service_dispatcher::start(SERVICE_NAME, ffi_service_main).map_err(|e| e.to_string())
}

fn service_main(_arguments: Vec<std::ffi::OsString>) {
    let _ = run_service();
}

fn service_status(
    current_state: ServiceState,
    controls_accepted: ServiceControlAccept,
    exit_code: u32,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state,
        controls_accepted,
        exit_code: ServiceExitCode::Win32(exit_code),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    }
}

fn report_error(status_handle: &ServiceStatusHandle, message: String) -> Result<(), String> {
    traceira_agent::log::emit(
        "service_error",
        &[("error", serde_json::Value::from(message.as_str()))],
    );
    let _ = status_handle.set_service_status(service_status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        1,
    ));
    Err(message)
}

fn run_service() -> Result<(), String> {
    let program_data = match std::env::var("ProgramData") {
        Ok(val) if !val.is_empty() => val,
        _ => String::from("C:\\ProgramData"),
    };
    let log_dir = PathBuf::from(program_data)
        .join("TraceiraAgent")
        .join("logs");
    let _ = std::fs::create_dir_all(&log_dir);
    let log_file = log_dir.join("agent.log");

    // agent.log plus five older files of 10 MiB each.
    traceira_agent::log::set_sink(traceira_agent::log::rotating_file_sink(
        log_file,
        10 * 1024 * 1024,
        5,
    ));

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let status_handle = service_control_handler::register(
        SERVICE_NAME,
        move |control: ServiceControl| match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        },
    )
    .map_err(|e| e.to_string())?;

    status_handle
        .set_service_status(service_status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            0,
        ))
        .map_err(|e| e.to_string())?;

    let path = CONFIG_PATH.get().and_then(|p| p.as_deref());
    let config = match traceira_agent::config::Config::load(path, &|name| std::env::var(name).ok())
    {
        Ok(cfg) => cfg,
        Err(e) => return report_error(&status_handle, e.to_string()),
    };

    let roots = match traceira_agent::link::builtin_roots() {
        Ok(r) => r,
        Err(e) => return report_error(&status_handle, e.to_string()),
    };
    let tls = traceira_agent::link::client_config(roots);

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return report_error(&status_handle, e.to_string()),
    };

    rt.block_on(traceira_agent::agent::run(config, tls, stop_rx));

    status_handle
        .set_service_status(service_status(
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            0,
        ))
        .map_err(|e| e.to_string())?;

    Ok(())
}

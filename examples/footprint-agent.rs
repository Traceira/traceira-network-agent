use std::io::Read;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: footprint-agent <config.toml> <ca.pem>");
        std::process::exit(2);
    }

    let config_path = std::path::Path::new(&args[1]);
    let ca_path = std::path::Path::new(&args[2]);

    let config = match traceira_agent::config::Config::load(Some(config_path), &|name| {
        std::env::var(name).ok()
    }) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };

    let pem = match std::fs::read(ca_path) {
        Ok(pem) => pem,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };

    let roots = match traceira_agent::link::roots_from_pem(&pem) {
        Ok(roots) => roots,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    };

    let tls = traceira_agent::link::client_config(roots);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio runtime");

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);

    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut buf);
        let _ = stop_tx.send(true);
    });

    rt.block_on(traceira_agent::agent::run(config, tls, stop_rx));
    drop(rt);

    eprintln!("peak_rss_bytes={}", peak_rss_bytes());
    std::process::exit(0);
}

#[cfg(target_os = "linux")]
fn peak_rss_bytes() -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("VmHWM:")
            && let Some(kb_str) = rest.split_whitespace().next()
            && let Ok(kb) = kb_str.parse::<u64>()
        {
            return kb.saturating_mul(1024);
        }
    }
    0
}

#[cfg(target_os = "macos")]
fn peak_rss_bytes() -> u64 {
    // SAFETY: `usage` is zero-initialized, which is valid for `libc::rusage`.
    // `libc::getrusage` safely fills `usage` when passed `libc::RUSAGE_SELF` and a valid pointer.
    unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        if libc::getrusage(libc::RUSAGE_SELF, &mut usage) == 0 {
            usage.ru_maxrss as u64
        } else {
            0
        }
    }
}

#[cfg(windows)]
fn peak_rss_bytes() -> u64 {
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    // SAFETY: `counters` is zero-initialized and its `cb` field is set to its struct size.
    // `GetCurrentProcess` returns a valid pseudo-handle to the current process.
    // `GetProcessMemoryInfo` receives the valid handle, a pointer to `counters`, and its size.
    unsafe {
        let mut counters: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        let process = GetCurrentProcess();
        if GetProcessMemoryInfo(process, &mut counters, counters.cb) != 0 {
            counters.PeakWorkingSetSize as u64
        } else {
            0
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn peak_rss_bytes() -> u64 {
    0
}

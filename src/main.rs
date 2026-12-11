use bbr3_edge_relay::config::{BackendKind, Config, GatewayTopology, RelayMode};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use std::{
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    process::ExitCode,
};

#[cfg(all(windows, target_env = "msvc"))]
mod packaging;
#[cfg(windows)]
mod probe;
#[cfg(windows)]
mod runtime;
#[cfg(windows)]
mod service;
mod status;

#[derive(Parser)]
#[command(
    version,
    about = "Selective IPv4/IPv6 TCP relay with Google's BBRv3 controller"
)]
struct Cli {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Emit machine-readable JSON on stdout.
    #[arg(long, global = true)]
    json: bool,
    /// Open the native desktop control panel.
    #[arg(long)]
    gui: bool,
    #[command(subcommand)]
    cmd: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run in the foreground until Ctrl+C.
    Run {
        #[arg(long, value_enum)]
        mode: Option<Mode>,
        #[arg(long, value_enum)]
        backend: Option<BackendArg>,
        #[arg(long, value_enum)]
        gateway_topology: Option<GatewayTopologyArg>,
    },
    /// Show NIC, CPU, RSS and NUMA capability.
    Probe {
        /// Open and close XDP queue 0 without redirecting traffic.
        #[arg(long)]
        check_xdp: bool,
    },
    /// Add a remote IP address to the running relay's configuration.
    AddIp { ip: IpAddr },
    /// Stop admitting new flows for this address. Existing flows drain.
    RemoveIp { ip: IpAddr },
    /// Print the metrics from the running instance as JSON.
    Status {
        /// Override the config and query this loopback IP:port.
        #[arg(long)]
        endpoint: Option<SocketAddr>,
    },
    /// Run the Named Pipe control-plane daemon in the foreground until Ctrl+C.
    Daemon,
    /// Install or control the Windows service.
    Service {
        #[command(subcommand)]
        action: Option<ServiceAction>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Mode {
    #[value(name = "local_host", alias = "local-host")]
    LocalHost,
    Gateway,
}

#[derive(Clone, Copy, ValueEnum)]
enum BackendArg {
    Auto,
    #[value(name = "native_xdp", alias = "native-xdp")]
    NativeXdp,
    #[value(name = "generic_xdp", alias = "generic-xdp")]
    GenericXdp,
    Windivert,
    Hybrid,
}

#[derive(Clone, Copy, ValueEnum)]
enum GatewayTopologyArg {
    #[value(name = "l3_router", alias = "l3-router")]
    L3Router,
    #[value(name = "l2_bridge", alias = "l2-bridge")]
    L2Bridge,
}

#[derive(Clone, Copy, Subcommand)]
enum ServiceAction {
    /// Register this EXE and config with SCM for manual startup.
    Install,
    /// Stop and unregister the service.
    Uninstall,
    /// Start the registered service and wait for startup.
    Start,
    /// Request a draining stop and wait for shutdown.
    Stop,
}

fn metrics_address(config: Option<&Path>, endpoint: Option<SocketAddr>) -> io::Result<SocketAddr> {
    if let Some(addr) = endpoint {
        return Ok(addr);
    }
    match config {
        Some(config) => Ok(Config::load(config)?.telemetry.listen),
        None => match Config::load(Path::new("config.toml")) {
            Ok(config) => Ok(config.telemetry.listen),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Ok(Config::default().telemetry.listen)
            }
            Err(error) => Err(error),
        },
    }
}

fn print_json(value: &Value, compact: bool) -> io::Result<()> {
    let mut out = io::stdout().lock();
    if compact {
        let encoded = serde_json::to_string(value).map_err(io::Error::other)?;
        write_ascii_json(&mut out, &encoded)?;
    } else {
        serde_json::to_writer_pretty(&mut out, value).map_err(io::Error::other)?;
    }
    writeln!(out)
}

fn write_ascii_json(out: &mut impl Write, encoded: &str) -> io::Result<()> {
    // Legacy PowerShell pipelines can decode native stdout in an OEM code page.
    // Non-ASCII characters in serialized JSON appear only inside quoted strings.
    let mut start = 0;
    for (index, ch) in encoded.char_indices().filter(|(_, ch)| !ch.is_ascii()) {
        out.write_all(&encoded.as_bytes()[start..index])?;
        for unit in ch.encode_utf16(&mut [0; 2]) {
            write!(out, "\\u{unit:04x}")?;
        }
        start = index + ch.len_utf8();
    }
    out.write_all(&encoded.as_bytes()[start..])
}

fn execute(args: Cli, default_gui: bool) -> io::Result<()> {
    let config = || {
        args.config
            .clone()
            .unwrap_or_else(|| PathBuf::from("config.toml"))
    };
    if args.gui || default_gui {
        if args.cmd.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--gui cannot be used with a subcommand",
            ));
        }
        #[cfg(windows)]
        {
            return launch_detached_gui(args.config.as_deref());
        }
        #[cfg(not(windows))]
        {
            return Err(unsupported());
        }
    }
    let Some(command) = args.cmd else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "specify a subcommand or --gui; see --help",
        ));
    };
    match command {
        Command::AddIp { ip } | Command::RemoveIp { ip } => {
            let add = matches!(command, Command::AddIp { .. });
            Config::edit_target(&config(), ip, add)?;
            if args.json {
                print_json(&json!({"address":ip,"in_allowlist":add}), true)?;
            }
            Ok(())
        }
        Command::Status { endpoint } => print_json(
            &status::query(metrics_address(args.config.as_deref(), endpoint)?)?,
            args.json,
        ),
        #[cfg(windows)]
        Command::Probe { check_xdp } => print_json(&probe::report(check_xdp)?, args.json),
        #[cfg(windows)]
        Command::Run {
            mode,
            backend,
            gateway_topology,
        } => console(&config(), mode, backend, gateway_topology, args.json),
        #[cfg(windows)]
        Command::Daemon => {
            use std::sync::{
                Arc,
                atomic::{AtomicBool, Ordering::Release},
            };
            let stop = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&stop);
            ctrlc::set_handler(move || flag.store(true, Release)).map_err(io::Error::other)?;
            service::run_control_daemon(&config(), &stop, || Ok(()))
        }
        #[cfg(windows)]
        Command::Service { action: None } => service::dispatch(config()),
        #[cfg(windows)]
        Command::Service {
            action: Some(action),
        } => {
            let result = service::admin::manage(action, &config())?;
            if args.json {
                print_json(&result, true)?;
            } else {
                println!(
                    "bbr3-edge-relay {}",
                    result["state"].as_str().unwrap_or_default()
                );
            }
            Ok(())
        }
        #[cfg(not(windows))]
        Command::Run { .. } | Command::Daemon | Command::Service { .. } | Command::Probe { .. } => {
            Err(unsupported())
        }
    }
}

fn main() -> ExitCode {
    #[cfg(all(windows, target_env = "msvc"))]
    if let Err(error) = packaging::initialize() {
        eprintln!("bbr3-edge-relay: {error}");
        return ExitCode::FAILURE;
    }
    let default_gui = std::env::args_os().len() == 1;
    match execute(Cli::parse(), default_gui) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("bbr3-edge-relay: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn resolve_sibling_gui_exe(current_exe: &Path) -> io::Result<PathBuf> {
    let candidate = current_exe.with_file_name("bbr3-gui.exe");
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "bbr3-gui.exe was not found next to bbr3-edge-relay.exe; on headless Windows Server Core, manage the relay via 'service' / 'run' / 'status' subcommands",
        ))
    }
}

#[cfg(windows)]
fn launch_detached_gui(config: Option<&Path>) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let gui_exe = resolve_sibling_gui_exe(&exe)?;
    let mut cmd = std::process::Command::new(gui_exe);
    if let Some(cfg) = config {
        cmd.arg("--config").arg(cfg);
    }
    let _child = cmd.spawn()?;
    Ok(())
}

#[cfg(not(windows))]
fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "the interception runtime requires Windows",
    )
}

#[cfg(windows)]
fn console(
    path: &std::path::Path,
    mode: Option<Mode>,
    backend: Option<BackendArg>,
    gateway_topology: Option<GatewayTopologyArg>,
    json_output: bool,
) -> io::Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Release},
    };
    let mut cfg = Config::load(path)?;
    if let Some(m) = mode {
        cfg.backend.mode = match m {
            Mode::LocalHost => RelayMode::LocalHost,
            Mode::Gateway => RelayMode::Gateway,
        };
    }
    if let Some(b) = backend {
        cfg.backend.kind = match b {
            BackendArg::Auto => BackendKind::Auto,
            BackendArg::NativeXdp => BackendKind::NativeXdp,
            BackendArg::GenericXdp => BackendKind::GenericXdp,
            BackendArg::Windivert => BackendKind::Windivert,
            BackendArg::Hybrid => BackendKind::Hybrid,
        };
    }
    if let Some(t) = gateway_topology {
        cfg.gateway.topology = match t {
            GatewayTopologyArg::L3Router => GatewayTopology::L3Router,
            GatewayTopologyArg::L2Bridge => GatewayTopology::L2Bridge,
        };
    }
    cfg.validate()?;
    let mode_label = cfg.backend.mode.to_string();
    let backend_label = cfg.backend.kind.to_string();
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    ctrlc::set_handler(move || flag.store(true, Release)).map_err(io::Error::other)?;
    service::admin::heal_stale_windivert_driver();
    runtime::run_with_config(path, &cfg, &stop, move || {
        if json_output {
            print_json(
                &json!({
                    "state": "running",
                    "mode": mode_label,
                    "requested_backend": backend_label,
                }),
                true,
            )?;
        } else {
            eprintln!("bbr3-edge-relay ready (mode={mode_label}, backend={backend_label})");
        }
        Ok(())
    })
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::{
        fs,
        net::TcpListener,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering::Release},
            mpsc,
        },
        thread,
        time::Duration,
    };
    #[test]
    fn parses_powershell_probe_status_and_service_commands() {
        let probe = Cli::try_parse_from(["relay", "probe", "--json", "--check-xdp"]).unwrap();
        assert!(probe.json);
        assert!(matches!(
            probe.cmd,
            Some(Command::Probe { check_xdp: true })
        ));

        let status =
            Cli::try_parse_from(["relay", "status", "--json", "--endpoint", "127.0.0.1:1111"])
                .unwrap();
        assert!(
            matches!(status.cmd, Some(Command::Status { endpoint: Some(addr) }) if addr.port() == 1111)
        );
        let service = Cli::try_parse_from(["relay", "service", "start", "--json"]).unwrap();
        assert!(service.json);
        assert!(matches!(
            service.cmd,
            Some(Command::Service {
                action: Some(ServiceAction::Start)
            })
        ));

        let entry = Cli::try_parse_from(["relay", "service", "--config", "a b.toml"]).unwrap();
        assert!(matches!(entry.cmd, Some(Command::Service { action: None })));
        assert_eq!(entry.config.as_deref(), Some(Path::new("a b.toml")));
    }
    #[test]
    fn rejects_non_loopback_status_without_connecting() {
        let error = status::query("192.0.2.1:9090".parse().unwrap()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
    #[test]
    fn compact_json_roundtrips_localized_nic_names_on_legacy_pipes() {
        let value = json!({"介面": "乙太網路 🦀 \"測試\" \\"});
        let mut ascii = Vec::new();
        write_ascii_json(&mut ascii, &value.to_string()).unwrap();
        assert!(ascii.is_ascii());
        assert_eq!(serde_json::from_slice::<Value>(&ascii).unwrap(), value);
    }
    #[test]
    fn empty_allowlist_starts_serves_status_and_stops_without_a_driver() {
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let dir = std::env::temp_dir().join(format!("bbr3-metrics-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("config.toml");
        let c = Config {
            telemetry: bbr3_edge_relay::config::TelemetryConfig {
                listen: addr,
                ..Default::default()
            },
            ..Default::default()
        };
        fs::write(&file, toml::to_string(&c).unwrap()).unwrap();
        let p = file.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            runtime::run(&p, &flag, move || tx.send(()).map_err(io::Error::other))
        });
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let observed = status::query(metrics_address(Some(&file), None).unwrap());
        stop.store(true, Release);
        worker.join().unwrap().unwrap();
        let value = observed.unwrap();
        assert_eq!(value["targets"], serde_json::json!({}));
        assert_eq!(value["flows"], serde_json::json!([]));
        fs::remove_file(file).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn concurrent_whitelist_edits_preserve_both_addresses() {
        let dir = std::env::temp_dir().join(format!("bbr3-edit-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("config.toml");
        fs::write(&p, "target_ips = []").unwrap();
        let a = "192.0.2.10".parse::<IpAddr>().unwrap();
        let b = "2001:db8::11".parse::<IpAddr>().unwrap();
        thread::scope(|s| {
            let one = s.spawn(|| Config::edit_target(&p, a, true));
            let two = s.spawn(|| Config::edit_target(&p, b, true));
            one.join().unwrap().unwrap();
            two.join().unwrap().unwrap();
        });
        assert_eq!(Config::load(&p).unwrap().target_ips, [a, b].into());
        Config::edit_target(&p, b, false).unwrap();
        assert_eq!(Config::load(&p).unwrap().target_ips, [a].into());
        fs::remove_file(p).unwrap();
        fs::remove_file(dir.join(".config.toml.lock")).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn resolves_sibling_gui_binary_only_when_present_for_server_core_safety() {
        let dir = std::env::temp_dir().join(format!("bbr3-gui-launch-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");
        let service_exe = dir.join("bbr3-edge-relay.exe");
        fs::write(&service_exe, b"").expect("dummy service exe");

        let missing = resolve_sibling_gui_exe(&service_exe)
            .expect_err("must fail on Server Core without GUI exe");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);

        let gui_exe = dir.join("bbr3-gui.exe");
        fs::write(&gui_exe, b"").expect("dummy gui exe");
        let resolved =
            resolve_sibling_gui_exe(&service_exe).expect("must locate sibling bbr3-gui.exe");
        assert_eq!(resolved, gui_exe);

        fs::remove_file(gui_exe).expect("cleanup gui");
        fs::remove_file(service_exe).expect("cleanup service");
        fs::remove_dir(dir).expect("cleanup dir");
    }
}

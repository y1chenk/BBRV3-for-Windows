use bbr3_edge_relay::{
    control::{
        config_store::ConfigStore,
        control_plane::{ControlPlane, unix_now_ms},
    },
    telemetry::server::{Metrics, WorkerCounters, serve as serve_metrics_http},
};
use bbr3_ipc::protocol::{IPC_PIPE_NAME, NicAdapterSummary, ServiceLifecycleState};
use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{
            AtomicBool,
            Ordering::{Acquire, Release},
        },
    },
    thread,
    time::{Duration, Instant},
};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};

const NAME: &str = "bbr3-edge-relay";
pub mod admin;
pub mod ipc_server;
static CONFIG: OnceLock<PathBuf> = OnceLock::new();
define_windows_service!(entry, service_main);

pub fn dispatch(path: PathBuf) -> io::Result<()> {
    CONFIG
        .set(path)
        .map_err(|_| io::Error::other("service already initialized"))?;
    service_dispatcher::start(NAME, entry).map_err(io::Error::other)
}

fn report(handle: ServiceStatusHandle, state: ServiceState, code: u32) -> io::Result<()> {
    let pending = matches!(
        state,
        ServiceState::StartPending | ServiceState::StopPending
    );
    handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: if code == 0 {
                ServiceExitCode::Win32(0)
            } else {
                ServiceExitCode::ServiceSpecific(code)
            },
            checkpoint: u32::from(pending),
            wait_hint: if pending {
                Duration::from_secs(20)
            } else {
                Duration::ZERO
            },
            process_id: None,
        })
        .map_err(io::Error::other)
}

fn discover_nic_summaries() -> (Vec<NicAdapterSummary>, bool) {
    let mut xdp_ok = false;
    let Ok(topo) = bbr3_edge_relay::interceptor::discover() else {
        return (Vec::new(), false);
    };
    let mut out = Vec::with_capacity(topo.nics.len());
    for nic in &topo.nics {
        if !nic.hardware && !nic.up {
            continue;
        }
        let native = false;
        let generic = nic.hardware && nic.up;
        if generic {
            xdp_ok = true;
        }
        out.push(NicAdapterSummary {
            if_index: nic.index,
            name: nic.name.clone(),
            description: nic.description.clone(),
            mac: nic.format_mac(),
            unicast_ips: nic.unicast_ips.iter().map(ToString::to_string).collect(),
            mtu: nic.mtu,
            link_speed_bps: nic.transmit_link_speed_bps,
            up: nic.up,
            hardware: nic.hardware,
            numa_node: nic.numa_node,
            rss_queues: nic.configured_queue_count(),
            native_xdp_supported: native,
            generic_xdp_supported: generic,
            xdp_detail: if generic {
                "Generic XDP probe-capable".into()
            } else {
                "Virtual / down adapter".into()
            },
            active_in_relay: nic.hardware && nic.up,
            tx_bps: 0,
            rx_bps: 0,
        });
    }
    (out, xdp_ok)
}

struct ManagedDataPlane {
    stop: Arc<AtomicBool>,
    join: thread::JoinHandle<io::Result<()>>,
}

struct ProcessCpuSampler {
    last_wall: Instant,
    last_proc_100ns: u64,
    logical_cpus: f64,
}

impl ProcessCpuSampler {
    fn new(logical_cpus: usize) -> Self {
        let cpus_u32 = u32::try_from(logical_cpus).unwrap_or(1).max(1);
        Self {
            last_wall: Instant::now(),
            last_proc_100ns: query_process_cpu_100ns().unwrap_or(0),
            logical_cpus: f64::from(cpus_u32),
        }
    }

    fn sample_pct(&mut self, now: Instant) -> Option<f32> {
        let cur_proc = query_process_cpu_100ns()?;
        let elapsed_s = now.saturating_duration_since(self.last_wall).as_secs_f64();
        if elapsed_s < 0.05 {
            return None;
        }
        let delta_100ns = cur_proc.saturating_sub(self.last_proc_100ns);
        self.last_wall = now;
        self.last_proc_100ns = cur_proc;
        let lo = u32::try_from(delta_100ns & 0xFFFF_FFFF).unwrap_or(0);
        let hi = u32::try_from(delta_100ns >> 32).unwrap_or(0);
        let proc_s = f64::from(hi).mul_add(4_294_967_296.0, f64::from(lo)) * 1e-7;
        let pct = ((proc_s / (elapsed_s * self.logical_cpus)) * 100.0).clamp(0.0, 100.0);
        Some(pct as f32)
    }
}

fn query_process_cpu_100ns() -> Option<u64> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::Threading::{GetCurrentProcess, GetProcessTimes},
    };
    let mut create = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = create;
    let mut kernel = create;
    let mut user = create;
    // SAFETY: `GetCurrentProcess()` pseudo-handle and stack `FILETIME` pointers are valid.
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &raw mut create,
            &raw mut exit,
            &raw mut kernel,
            &raw mut user,
        )
    };
    if ok == 0 {
        return None;
    }
    let to_u64 = |ft: FILETIME| (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    Some(to_u64(kernel).saturating_add(to_u64(user)))
}

/// Host the Named Pipe control plane, 1 Hz telemetry/DNS loop, and supervised data plane
/// with bounded exponential-backoff fault recovery (Spec 5.4).
///
/// # Errors
/// Returns an I/O error if config store or Named Pipe server initialization fails.
#[expect(
    clippy::too_many_lines,
    reason = "Coordinates Named Pipe IPC, HTTP /metrics, 1 Hz telemetry, and supervised data-plane lifecycle in one loop"
)]
pub fn run_control_daemon(
    config_path: &Path,
    stop: &Arc<AtomicBool>,
    on_ready: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let profiles_dir = config_path
        .parent()
        .map_or_else(|| PathBuf::from("profiles"), |p| p.join("profiles"));
    let store = ConfigStore::open(config_path, profiles_dir)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let initial_listen = store.snapshot().config.telemetry.listen;
    let (nics, xdp_avail) = discover_nic_summaries();
    let hw = ipc_server::detect_hardware_inventory(xdp_avail);
    let logical_cpus = hw.logical_processors;
    let metrics = Arc::new(Metrics {
        workers: (0..logical_cpus.clamp(1, 256))
            .map(|_| WorkerCounters::default())
            .collect(),
        ..Default::default()
    });
    admin::heal_stale_windivert_driver();
    let http_thread =
        serve_metrics_http(initial_listen, Arc::clone(&metrics), Arc::clone(stop)).ok();

    let mut cp = ControlPlane::new(
        store,
        ipc_server::Win32DnsResolver,
        Arc::clone(&metrics),
        hw,
    );
    cp.nic_inventory = nics;
    cp.xdp_available = xdp_avail;
    cp.windivert_available = std::env::current_exe()
        .ok()
        .is_some_and(|exe| exe.with_file_name("WinDivert64.sys").is_file());
    cp.driver_healthy = cp.xdp_available || cp.windivert_available;
    cp.driver_status_label = if cp.driver_healthy {
        "正常運行".into()
    } else {
        "驅動未就緒".into()
    };
    cp.set_running_state(true);

    let control = Arc::new(Mutex::new(cp));
    let pipe_thread = ipc_server::spawn_named_pipe_server(
        IPC_PIPE_NAME.to_owned(),
        Arc::clone(&control),
        Arc::clone(stop),
    )?;
    on_ready()?;

    let mut dp: Option<ManagedDataPlane> = None;
    let mut next_retry_at: Option<Instant> = None;
    let mut backoff_secs: u64 = 1;
    let mut cpu_sampler = ProcessCpuSampler::new(logical_cpus);
    let mut next_tick = Instant::now();

    while !stop.load(Acquire) {
        let now = Instant::now();

        // 1. Reap unexpected data-plane exit outside the control lock.
        if dp.as_ref().is_some_and(|h| h.join.is_finished())
            && let Some(h) = dp.take()
        {
            let exit_msg = match h.join.join() {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e.to_string()),
                Err(_) => Some("data-plane supervisor thread panicked".into()),
            };
            if let Ok(mut guard) = control.lock()
                && guard.service_desired_running()
            {
                let detail = exit_msg.unwrap_or_else(|| "data plane exited unexpectedly".into());
                guard.logs.record(
                    unix_now_ms(),
                    "ERROR",
                    "DATA_PLANE_EXIT",
                    "supervisor",
                    format!("Data plane exited (retrying in {backoff_secs}s): {detail}"),
                    None,
                );
                guard.state = ServiceLifecycleState::FaultRecovering;
                next_retry_at = Some(now + Duration::from_secs(backoff_secs));
                backoff_secs = backoff_secs.saturating_mul(2).min(30);
            }
        }

        // 2. Snapshot desired lifecycle state and config without holding the lock across joins.
        let mut desired_running = false;
        let mut restart_req = false;
        let mut snap_cfg = None;
        if let Ok(mut guard) = control.lock() {
            desired_running = guard.service_desired_running();
            restart_req = guard.take_restart_requested();
            if restart_req {
                next_retry_at = None;
                backoff_secs = 1;
            }
            if desired_running && (dp.is_none() || restart_req) {
                snap_cfg = Some(guard.store.snapshot().config.clone());
            }
            if now >= next_tick {
                let ws = ipc_server::current_working_set_bytes();
                let cpu_pct = cpu_sampler.sample_pct(now);
                let now_ms = unix_now_ms();
                guard.tick_1hz(cpu_pct, ws, now, now_ms);
                if dp.is_some() && guard.state == ServiceLifecycleState::Running {
                    backoff_secs = 1;
                }
                next_tick = now + Duration::from_secs(1);
            }
        }

        // 3. Stop existing data plane if pausing or restarting.
        if (!desired_running || restart_req)
            && let Some(h) = dp.take()
        {
            h.stop.store(true, Release);
            let _ = h.join.join();
            metrics.flows.clear();
            metrics.gateway_flows.clear();
            if let Ok(mut d) = metrics.runtime.write() {
                d.operational = false;
            }
            if !desired_running {
                next_retry_at = None;
                backoff_secs = 1;
                if let Ok(mut guard) = control.lock() {
                    guard.state = ServiceLifecycleState::Stopped;
                }
            }
        }

        // 4. Spawn supervised data plane when desired and backoff elapsed.
        if desired_running
            && dp.is_none()
            && next_retry_at.is_none_or(|t| now >= t)
            && let Some(cfg) = snap_cfg
        {
            next_retry_at = None;
            let dp_stop = Arc::new(AtomicBool::new(false));
            let dp_stop_c = Arc::clone(&dp_stop);
            let cfg_path = config_path.to_path_buf();
            let m_clone = Arc::clone(&metrics);
            let m_ready = Arc::clone(&metrics);
            let ctrl_ready = Arc::clone(&control);
            admin::heal_stale_windivert_driver();
            match thread::Builder::new()
                .name("bbr3-dataplane".into())
                .spawn(move || {
                    crate::runtime::run_managed(&cfg_path, &cfg, &m_clone, &dp_stop_c, move || {
                        if let Ok(mut g) = ctrl_ready.lock() {
                            if g.service_desired_running() {
                                g.state = ServiceLifecycleState::Running;
                            }
                            let backend_lbl = m_ready
                                .runtime
                                .read()
                                .map_or_else(|_| "unknown".into(), |d| d.active_backend.clone());
                            g.logs.record(
                                unix_now_ms(),
                                "INFO",
                                "DATA_PLANE_READY",
                                "supervisor",
                                format!("BBRv3 packet data plane active ({backend_lbl})"),
                                None,
                            );
                        }
                        Ok(())
                    })
                }) {
                Ok(join) => {
                    dp = Some(ManagedDataPlane {
                        stop: dp_stop,
                        join,
                    });
                }
                Err(e) => {
                    if let Ok(mut guard) = control.lock() {
                        guard.logs.record(
                            unix_now_ms(),
                            "ERROR",
                            "DATA_PLANE_SPAWN",
                            "supervisor",
                            format!("Failed to spawn data-plane thread: {e}"),
                            None,
                        );
                        guard.state = ServiceLifecycleState::FaultRecovering;
                    }
                    next_retry_at = Some(now + Duration::from_secs(backoff_secs));
                    backoff_secs = backoff_secs.saturating_mul(2).min(30);
                }
            }
        }

        thread::sleep(Duration::from_millis(100));
    }

    if let Some(h) = dp.take() {
        h.stop.store(true, Release);
        let _ = h.join.join();
    }
    ipc_server::wake_pipe_listener(IPC_PIPE_NAME);
    let _ = pipe_thread.join();
    if let Some(h) = http_thread {
        let _ = h.join();
    }
    Ok(())
}

fn service_main(_: Vec<OsString>) {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let shared = Arc::new(OnceLock::new());
    let notify = shared.clone();
    let handler = service_control_handler::register(NAME, move |event| match event {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            flag.store(true, Release);
            if let Some(h) = notify.get() {
                let _ = report(*h, ServiceState::StopPending, 0);
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    });
    let Ok(handle) = handler else { return };
    let _ = shared.set(handle);
    let result = report(handle, ServiceState::StartPending, 0).and_then(|()| {
        let path = CONFIG
            .get()
            .cloned()
            .ok_or_else(|| io::Error::other("missing service configuration"))?;
        run_control_daemon(&path, &stop, move || {
            report(handle, ServiceState::Running, 0)
        })
    });
    let _ = report(handle, ServiceState::Stopped, u32::from(result.is_err()));
}

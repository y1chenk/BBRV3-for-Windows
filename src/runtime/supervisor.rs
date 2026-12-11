use super::{
    Acquire, Arc, AtomicBool, Config, Duration, Event, EventSender, Instant, Metrics, RELOAD,
    Release, WorkerShard, io, placement, server, thread, xdp_runtime,
};
use bbr3_edge_relay::{
    config::{BackendKind, FallbackPolicy, RelayMode},
    control::{dns_tracker::DnsSnapshot, rule_compiler::CompiledRuleSet},
    telemetry::server::RuntimeDescriptor,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

fn allows_windivert_after_xdp_failure(config: &Config) -> bool {
    config.backend.mode == RelayMode::LocalHost
        && matches!(
            config.backend.kind,
            BackendKind::Auto | BackendKind::Hybrid | BackendKind::GenericXdp
        )
        && config.backend.fallback_policy == FallbackPolicy::AllowWindivert
}

fn runtime_fallback_allowed(
    config: &Config,
    shutdown_requested: bool,
    readiness_failed: bool,
) -> bool {
    !shutdown_requested && !readiness_failed && allows_windivert_after_xdp_failure(config)
}

pub(super) fn run(
    path: &std::path::Path,
    config: &Config,
    stop: &Arc<AtomicBool>,
    ready: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let cpus = placement::placements(config)?;
    let count = cpus.len();
    let metrics = Arc::new(Metrics {
        workers: (0..count)
            .map(|_| bbr3_edge_relay::telemetry::server::WorkerCounters::default())
            .collect(),
        ..Default::default()
    });
    let http = server::serve(config.telemetry.listen, metrics.clone(), stop.clone())?;
    let result = run_inner(path, config, &metrics, stop, cpus, false, ready);
    stop.store(true, Release);
    let _ = http.join();
    result
}

pub(super) fn run_managed(
    path: &std::path::Path,
    config: &Config,
    metrics: &Arc<Metrics>,
    stop: &Arc<AtomicBool>,
    ready: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let mut cpus = placement::placements(config)?;
    cpus.truncate(metrics.workers.len().max(1));
    run_inner(path, config, metrics, stop, cpus, true, ready)
}

fn run_inner(
    path: &std::path::Path,
    config: &Config,
    metrics: &Arc<Metrics>,
    stop: &Arc<AtomicBool>,
    cpus: Vec<Option<bbr3_edge_relay::interceptor::Cpu>>,
    managed_by_control_plane: bool,
    ready: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    // 1. Primary Enterprise Data Plane: Native XDP -> Generic XDP (Hybrid Local-Host or Pure Gateway).
    let mut ready_opt = Some(ready);
    let mut xdp_failures = Vec::new();
    let skip_idle_xdp = config.backend.kind == BackendKind::Auto
        && config.backend.mode == RelayMode::LocalHost
        && !config.auto_accelerate_tcp
        && config.target_ips.is_empty()
        && config.rules.is_empty()
        && !config.inbound.enabled;

    if !managed_by_control_plane || metrics.rules_epoch.load(Acquire) == 0 {
        let initial_rules = Arc::new(CompiledRuleSet::compile(config, &DnsSnapshot::default(), 1));
        metrics.publish_compiled_rules(initial_rules);
    }

    if config.backend.kind != BackendKind::Windivert && !skip_idle_xdp {
        let mut readiness_failed = false;
        match xdp_runtime::try_run_xdp(config, metrics, stop, || {
            let result = ready_opt.take().map_or(Ok(()), |cb| cb());
            readiness_failed = result.is_err();
            result
        }) {
            Ok(Err(error))
                if runtime_fallback_allowed(config, stop.load(Acquire), readiness_failed) =>
            {
                // try_run_xdp has joined every worker and detached the XDP programs.
                // Only new connections enter the legacy runtime; existing split flows
                // have been aborted by worker shutdown and must reconnect.
                xdp_failures.push(format!("XDP runtime failed: {error}"));
            }
            Ok(run_result) => {
                stop.store(true, Release);
                return run_result;
            }
            Err(reasons) => {
                xdp_failures = reasons;
                let must_fail_closed = !allows_windivert_after_xdp_failure(config);
                if must_fail_closed {
                    metrics.set_runtime_descriptor(RuntimeDescriptor {
                        active_backend: config.backend.kind.to_string(),
                        relay_mode: config.backend.mode.to_string(),
                        gateway_topology: (config.backend.mode == RelayMode::Gateway)
                            .then(|| config.gateway.topology.to_string()),
                        redirect_mechanism: "none".into(),
                        hooks: "none".into(),
                        operational: false,
                        hardware_validation_status: "Fail-Closed: Required XDP Backend Unavailable"
                            .into(),
                        toeplitz_steering_verified: false,
                        large_pages_active: false,
                        backend_failure_reasons: xdp_failures.clone(),
                    });
                    stop.store(true, Release);
                    return Err(io::Error::other(format!(
                        "fail-closed backend '{}' ({}): {}",
                        config.backend.kind,
                        config.backend.mode,
                        xdp_failures.join("; ")
                    )));
                }
            }
        }
    }

    set_windivert_descriptor(config, metrics, xdp_failures);
    run_windivert(
        path,
        config,
        stop,
        metrics,
        cpus,
        managed_by_control_plane,
        ready_opt,
    )
}

fn set_windivert_descriptor(config: &Config, metrics: &Metrics, xdp_failures: Vec<String>) {
    // 2. Legacy Compatibility Backend: WinDivert (LocalHost only).
    metrics.set_runtime_descriptor(RuntimeDescriptor {
        active_backend: "WinDivertFallback".into(),
        relay_mode: config.backend.mode.to_string(),
        gateway_topology: None,
        redirect_mechanism: "wfp_only".into(),
        hooks: "WFP_NETWORK_LAYER".into(),
        operational: true,
        hardware_validation_status: if xdp_failures.is_empty() {
            "WinDivert Compatibility Mode (Hardware Validation Pending)".into()
        } else {
            "Fell back to WinDivert — Native XDP Hardware Validation Pending".into()
        },
        toeplitz_steering_verified: false,
        large_pages_active: false,
        backend_failure_reasons: xdp_failures,
    });
}

fn run_windivert(
    path: &std::path::Path,
    config: &Config,
    stop: &Arc<AtomicBool>,
    metrics: &Arc<Metrics>,
    cpus: Vec<Option<bbr3_edge_relay::interceptor::Cpu>>,
    managed_by_control_plane: bool,
    mut ready_opt: Option<impl FnOnce() -> io::Result<()>>,
) -> io::Result<()> {
    let count = cpus.len();
    let (started, starts) = crossbeam_channel::bounded(count);
    let (ended, ends) = crossbeam_channel::bounded(count);
    let mut workers = Vec::with_capacity(count);
    let mut channels = Vec::with_capacity(count);
    let result = (|| {
        for (id, cpu) in cpus.into_iter().enumerate() {
            let (tx, rx) = EventSender::channel(config.runtime.queue_batches)?;
            channels.push(tx.clone());
            let (flag, metrics, cfg) = (stop.clone(), metrics.clone(), config.clone());
            let (started, ended) = (started.clone(), ended.clone());
            workers.push(
                thread::Builder::new()
                    .name(format!("bbr3-worker-{id}"))
                    .spawn(move || {
                        let result = (|| {
                            placement::pin(cpu)?;
                            let mut worker =
                                WorkerShard::new(id, count, cfg, metrics, flag, tx, rx)?;
                            let result = catch_unwind(AssertUnwindSafe(|| {
                                worker.run(move || started.send(()).map_err(io::Error::other))
                            }))
                            .unwrap_or_else(|_| Err(io::Error::other("transport worker panicked")));
                            let cleanup = worker.shutdown();
                            result.and(cleanup)
                        })();
                        let _ = ended.send(());
                        result
                    })?,
            );
        }
        drop(started);
        drop(ended);
        if starts.iter().count() != count {
            return Err(io::Error::other("worker startup failed"));
        }
        if let Some(cb) = ready_opt.take() {
            cb()?;
        }
        let mut next = Instant::now() + RELOAD;
        let mut last_epoch = metrics.rules_epoch.load(Acquire);
        let mut wanted = metrics.current_rules();
        let mut last_target_ips = config.target_ips.clone();
        let mut last_rules = config.rules.clone();
        let mut last_auto = config.auto_accelerate_tcp;
        let mut notify = vec![false; count];
        while !stop.load(Acquire) {
            if ends.recv_timeout(Duration::from_millis(100)).is_ok() {
                break;
            }
            let current_epoch = metrics.rules_epoch.load(Acquire);
            if current_epoch != last_epoch {
                last_epoch = current_epoch;
                wanted = metrics.current_rules();
                notify.fill(true);
            } else if !managed_by_control_plane && Instant::now() >= next {
                if let Ok(cfg) = Config::load(path)
                    && (cfg.target_ips != last_target_ips
                        || cfg.rules != last_rules
                        || cfg.auto_accelerate_tcp != last_auto)
                {
                    last_target_ips = cfg.target_ips.clone();
                    last_rules = cfg.rules.clone();
                    last_auto = cfg.auto_accelerate_tcp;
                    let next_epoch = last_epoch.saturating_add(1);
                    let compiled = Arc::new(CompiledRuleSet::compile(
                        &cfg,
                        &DnsSnapshot::default(),
                        next_epoch,
                    ));
                    metrics.publish_compiled_rules(Arc::clone(&compiled));
                    last_epoch = next_epoch;
                    wanted = compiled;
                    notify.fill(true);
                }
                next = Instant::now() + RELOAD;
            }
            for (dirty, channel) in notify.iter_mut().zip(&channels) {
                if *dirty && channel.try_send(Event::Rules(wanted.clone())).is_ok() {
                    *dirty = false;
                }
            }
        }
        Ok(())
    })();
    stop.store(true, Release);
    for tx in channels {
        let _ = tx.try_send(Event::Stop);
    }
    let mut worker_error = None;
    for worker in workers {
        if let Err(error) = worker
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("worker panicked")))
        {
            worker_error.get_or_insert(error);
        }
    }
    worker_error.map_or(result, Err)
}

#[cfg(test)]
mod tests {
    use super::{
        BackendKind, Config, FallbackPolicy, RelayMode, allows_windivert_after_xdp_failure,
        runtime_fallback_allowed,
    };

    #[test]
    fn runtime_failure_only_restarts_allowed_localhost_and_not_explicit_stop() {
        let mut cfg = Config::default();
        cfg.backend.mode = RelayMode::LocalHost;
        cfg.backend.kind = BackendKind::Hybrid;
        cfg.backend.fallback_policy = FallbackPolicy::AllowWindivert;
        assert!(runtime_fallback_allowed(&cfg, false, false));
        assert!(!runtime_fallback_allowed(&cfg, true, false));
        assert!(!runtime_fallback_allowed(&cfg, false, true));
        cfg.backend.mode = RelayMode::Gateway;
        assert!(!runtime_fallback_allowed(&cfg, false, false));
    }

    #[test]
    fn software_fallback_matrix_never_downgrades_gateway_or_explicit_native() {
        let mut cfg = Config::default();
        for mode in [RelayMode::LocalHost, RelayMode::Gateway] {
            cfg.backend.mode = mode;
            for kind in [
                BackendKind::Auto,
                BackendKind::Hybrid,
                BackendKind::GenericXdp,
                BackendKind::NativeXdp,
            ] {
                cfg.backend.kind = kind;
                for policy in [
                    FallbackPolicy::FailClosed,
                    FallbackPolicy::AllowGenericXdp,
                    FallbackPolicy::AllowWindivert,
                ] {
                    cfg.backend.fallback_policy = policy;
                    assert_eq!(
                        allows_windivert_after_xdp_failure(&cfg),
                        mode == RelayMode::LocalHost
                            && kind != BackendKind::NativeXdp
                            && policy == FallbackPolicy::AllowWindivert
                    );
                }
            }
        }
    }
}

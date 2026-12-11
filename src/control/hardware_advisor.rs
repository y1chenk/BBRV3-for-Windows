use crate::config::{Config, PacingMode, PollMode};
use bbr3_ipc::{protocol::ProfileRecommendation, schema::PerformanceProfileKind};

#[derive(Clone, Copy, Debug)]
pub struct HardwareInventory {
    pub physical_cores: usize,
    pub logical_processors: usize,
    pub numa_nodes: usize,
    pub total_memory_mib: u64,
    pub max_nic_speed_bps: u64,
    pub xdp_available: bool,
}

#[must_use]
pub fn recommend_profiles(hw: HardwareInventory) -> Vec<ProfileRecommendation> {
    let cores = hw.physical_cores.max(1);
    let ram = hw.total_memory_mib.max(2048);

    // Never emit unbounded maximums; derive safe RAM & core ceilings from real host inventory (Spec 5.3).
    let ram_cap_mib = u32::try_from((ram / 4).clamp(128, 16_384)).unwrap_or(16_384);

    let ps_workers = (cores / 4).clamp(1, 4);
    let ps_buf = (ram_cap_mib / 8).clamp(64, 512);

    let bal_workers = (cores / 2).clamp(1, 16);
    let bal_buf = (ram_cap_mib / 4).clamp(256, 2048);

    let hp_workers = cores.saturating_sub(1).clamp(1, 64);
    let hp_buf = (ram_cap_mib / 2).clamp(512, 4096);

    let ext_workers = hw.logical_processors.clamp(1, 128);
    let ext_buf = ram_cap_mib.clamp(1024, 8192);

    let prefer_high = hw.max_nic_speed_bps >= 1_000_000_000 && cores >= 8 && ram >= 16_384;

    vec![
        ProfileRecommendation {
            profile: PerformanceProfileKind::PowerSaver,
            recommended: false,
            rationale: format!(
                "Event-driven wake with {ps_workers} workers and {ps_buf} MiB buffer for minimal idle power"
            ),
            workers: ps_workers,
            max_flows: (ps_workers * 256).clamp(256, 2048),
            buffer_limit_mib: ps_buf,
            per_flow_limit_mib: 64,
            poll_mode: "event_driven".into(),
            spin_window_us: 0,
            umem_frames_per_queue: 2048,
        },
        ProfileRecommendation {
            profile: PerformanceProfileKind::Balanced,
            recommended: !prefer_high,
            rationale: format!(
                "Adaptive polling on {bal_workers}/{cores} physical cores with {bal_buf} MiB TCP budget"
            ),
            workers: bal_workers,
            max_flows: (bal_workers * 512).clamp(512, 8192),
            buffer_limit_mib: bal_buf,
            per_flow_limit_mib: 128,
            poll_mode: "adaptive".into(),
            spin_window_us: 25,
            umem_frames_per_queue: 4096,
        },
        ProfileRecommendation {
            profile: PerformanceProfileKind::HighPerformance,
            recommended: prefer_high,
            rationale: format!(
                "Physical-core affinity ({hp_workers} workers), {hp_buf} MiB budget, 40 µs pacer spin for 1–25 GbE"
            ),
            workers: hp_workers,
            max_flows: (hp_workers * 1024).clamp(1024, 32_768),
            buffer_limit_mib: hp_buf,
            per_flow_limit_mib: 128,
            poll_mode: "adaptive".into(),
            spin_window_us: 40,
            umem_frames_per_queue: 8192,
        },
        ProfileRecommendation {
            profile: PerformanceProfileKind::Extreme,
            recommended: false,
            rationale: format!(
                "Busy-poll low-jitter mode ({ext_workers} threads, {ext_buf} MiB budget; higher CPU draw)"
            ),
            workers: ext_workers,
            max_flows: (ext_workers * 1024).clamp(2048, 65_536),
            buffer_limit_mib: ext_buf,
            per_flow_limit_mib: 256,
            poll_mode: "busy_poll".into(),
            spin_window_us: 100,
            umem_frames_per_queue: 16_384,
        },
    ]
}

pub fn apply_recommendation_to_config(cfg: &mut Config, rec: &ProfileRecommendation) {
    cfg.active_profile = rec.profile;
    cfg.runtime.workers = rec.workers;
    cfg.max_flows = rec.max_flows;
    cfg.buffer_limit_mib = rec.buffer_limit_mib;
    cfg.per_flow_limit_mib = rec.per_flow_limit_mib;
    cfg.pacer.spin_window_us = rec.spin_window_us;
    cfg.xdp.umem_frames_per_queue = rec.umem_frames_per_queue;
    cfg.xdp.poll_mode = match rec.poll_mode.as_str() {
        "busy_poll" => PollMode::BusyPoll,
        "event_driven" => PollMode::EventDriven,
        _ => PollMode::Adaptive,
    };
    cfg.pacer.mode = match rec.profile {
        PerformanceProfileKind::Extreme => PacingMode::TscBusy,
        PerformanceProfileKind::PowerSaver => PacingMode::HybridTimer,
        _ => PacingMode::Adaptive,
    };
}

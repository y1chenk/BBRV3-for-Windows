use bbr3_ipc::protocol::{LogEntrySnapshot, SevereAlertEvent};
use std::collections::{BTreeMap, VecDeque};

pub const MAX_LOG_ENTRIES: usize = 4_096;
pub const MAX_SEVERE_ALERTS: usize = 128;
pub const SEVERE_ALERT_THROTTLE_MS: u64 = 300_000;

pub struct LogSink {
    next_seq: u64,
    next_alert_seq: u64,
    entries: VecDeque<LogEntrySnapshot>,
    alerts: VecDeque<SevereAlertEvent>,
    alert_last_emitted_ms: BTreeMap<String, u64>,
}

impl Default for LogSink {
    fn default() -> Self {
        Self::new()
    }
}

impl LogSink {
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_seq: 1,
            next_alert_seq: 1,
            entries: VecDeque::with_capacity(256),
            alerts: VecDeque::with_capacity(32),
            alert_last_emitted_ms: BTreeMap::new(),
        }
    }

    pub fn record(
        &mut self,
        timestamp_unix_ms: u64,
        level: &str,
        code: &str,
        source: &str,
        message: impl Into<String>,
        actor: Option<String>,
    ) {
        let msg = sanitize_log_text(&message.into());
        match level {
            "ERROR" => tracing::error!(code, source, actor = ?actor, "{msg}"),
            "WARN" => tracing::warn!(code, source, actor = ?actor, "{msg}"),
            _ => tracing::info!(code, source, actor = ?actor, "{msg}"),
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if self.entries.len() >= MAX_LOG_ENTRIES {
            let _ = self.entries.pop_front();
        }
        self.entries.push_back(LogEntrySnapshot {
            seq,
            timestamp_unix_ms,
            level: level.to_owned(),
            code: code.to_owned(),
            source: source.to_owned(),
            message: msg,
            actor,
        });
    }

    pub fn record_audit(
        &mut self,
        timestamp_unix_ms: u64,
        actor: &str,
        operation: &str,
        old_version: u64,
        new_version: u64,
        outcome: &str,
    ) {
        self.record(
            timestamp_unix_ms,
            "AUDIT",
            "CONFIG_AUDIT",
            "control_plane",
            format!("op={operation} version=v{old_version}->v{new_version} outcome={outcome}"),
            Some(actor.to_owned()),
        );
    }

    /// Emit a Windows-notification-eligible severe alert with per-code throttling (Spec 5.4).
    /// Returns `true` if emitted, `false` if suppressed by the throttle window.
    pub fn emit_severe_alert(
        &mut self,
        timestamp_unix_ms: u64,
        code: &str,
        title: &str,
        detail: &str,
    ) -> bool {
        self.record(timestamp_unix_ms, "ERROR", code, "supervisor", detail, None);
        if let Some(&last_ms) = self.alert_last_emitted_ms.get(code)
            && timestamp_unix_ms.saturating_sub(last_ms) < SEVERE_ALERT_THROTTLE_MS
        {
            return false;
        }
        self.alert_last_emitted_ms
            .insert(code.to_owned(), timestamp_unix_ms);
        let seq = self.next_alert_seq;
        self.next_alert_seq = self.next_alert_seq.saturating_add(1);
        if self.alerts.len() >= MAX_SEVERE_ALERTS {
            let _ = self.alerts.pop_front();
        }
        self.alerts.push_back(SevereAlertEvent {
            seq,
            timestamp_unix_ms,
            code: code.to_owned(),
            title: title.to_owned(),
            detail: sanitize_log_text(detail),
        });
        true
    }

    #[must_use]
    pub fn poll_alerts(&self, since_seq: u64) -> (u64, Vec<SevereAlertEvent>) {
        let latest = self.next_alert_seq.saturating_sub(1);
        let items = self
            .alerts
            .iter()
            .filter(|a| a.seq > since_seq)
            .cloned()
            .collect();
        (latest, items)
    }

    #[must_use]
    pub fn query(
        &self,
        page: u32,
        page_size: u32,
        level_filter: Option<&str>,
        keyword: &str,
    ) -> (u32, Vec<LogEntrySnapshot>) {
        let kw = keyword.trim().to_ascii_lowercase();
        let filtered: Vec<_> = self
            .entries
            .iter()
            .rev()
            .filter(|e| {
                if let Some(lvl) = level_filter
                    && !lvl.is_empty()
                    && !e.level.eq_ignore_ascii_case(lvl)
                {
                    return false;
                }
                kw.is_empty()
                    || e.message.to_ascii_lowercase().contains(&kw)
                    || e.code.to_ascii_lowercase().contains(&kw)
                    || e.source.to_ascii_lowercase().contains(&kw)
            })
            .cloned()
            .collect();
        let total = u32::try_from(filtered.len()).unwrap_or(u32::MAX);
        let safe_size = page_size.clamp(1, 500) as usize;
        let start = (page as usize).saturating_mul(safe_size);
        if start >= filtered.len() {
            return (total, Vec::new());
        }
        let end = start.saturating_add(safe_size).min(filtered.len());
        (total, filtered[start..end].to_vec())
    }
}

fn sanitize_log_text(raw: &str) -> String {
    // Strip control characters and avoid leaking bearer/session tokens into logs (Spec 3.2).
    let mut cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect();
    if let Some(idx) = cleaned.to_ascii_lowercase().find("token=") {
        cleaned.truncate(idx);
        cleaned.push_str("token=[REDACTED]");
    }
    cleaned
}

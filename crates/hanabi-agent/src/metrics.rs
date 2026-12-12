use std::collections::HashMap;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use hanabi_common::dto::ReportedStatus;

/// Point-in-time metrics snapshot emitted in agent heartbeats.
pub struct MetricsSnapshot {
    /// Agent uptime in seconds.
    pub uptime_secs: u64,
    /// Reported operational health status.
    pub reported_status: ReportedStatus,
    /// Total events evaluated since startup.
    pub events_total: u64,
    /// Total alerts generated since startup.
    pub alerts_total: u64,
    /// Total alerts dropped due to buffer overflow.
    pub dropped_alerts: u64,
    /// Total record/JSON parse errors observed.
    pub parse_errors: u64,
    /// Observed events per second since the prior snapshot window.
    pub eps: f64,
    /// Observed alerts per minute since the prior snapshot window.
    pub alerts_per_min: f64,
    /// Cumulative event counts keyed by detected format.
    pub format_counts: HashMap<String, u64>,
    /// Cumulative event counts keyed by classified schema.
    pub schema_counts: HashMap<String, u64>,
    /// Most recent degraded error message, if any.
    pub last_error: Option<String>,
}

struct RateBaseline {
    at: Instant,
    events: u64,
    alerts: u64,
}

/// Thread-safe operational metrics and degraded-state tracker for an agent instance.
pub struct AgentMetrics {
    started_at: Instant,
    events_total: AtomicU64,
    alerts_total: AtomicU64,
    dropped_alerts: AtomicU64,
    parse_errors: AtomicU64,
    degraded: AtomicBool,
    last_error: RwLock<Option<String>>,
    format_counts: RwLock<HashMap<String, u64>>,
    schema_counts: RwLock<HashMap<String, u64>>,
    rate_baseline: RwLock<RateBaseline>,
}

impl Default for AgentMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentMetrics {
    /// Creates a new zeroed [`AgentMetrics`] instance anchored to the current instant.
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            started_at: now,
            events_total: AtomicU64::new(0),
            alerts_total: AtomicU64::new(0),
            dropped_alerts: AtomicU64::new(0),
            parse_errors: AtomicU64::new(0),
            degraded: AtomicBool::new(false),
            last_error: RwLock::new(None),
            format_counts: RwLock::new(HashMap::new()),
            schema_counts: RwLock::new(HashMap::new()),
            rate_baseline: RwLock::new(RateBaseline {
                at: now,
                events: 0,
                alerts: 0,
            }),
        }
    }

    /// Records a single evaluated event, updating format, schema, and parse-error counters.
    pub fn record_event(&self, format: &str, schema: &str, had_parse_error: bool) {
        self.events_total.fetch_add(1, Ordering::Relaxed);
        if had_parse_error {
            self.parse_errors.fetch_add(1, Ordering::Relaxed);
        }
        if let Ok(mut map) = self.format_counts.write() {
            *map.entry(format.to_string()).or_insert(0) += 1;
        }
        if let Ok(mut map) = self.schema_counts.write() {
            *map.entry(schema.to_string()).or_insert(0) += 1;
        }
    }

    /// Increments the total generated alerts counter by `count`.
    pub fn record_alerts(&self, count: u64) {
        if count > 0 {
            self.alerts_total.fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Increments the dropped-alert counter and marks the agent as degraded.
    pub fn record_dropped_alert(&self) {
        self.dropped_alerts.fetch_add(1, Ordering::Relaxed);
        self.set_degraded("alert buffer reached capacity; oldest alert dropped");
    }

    /// Marks the agent as degraded with `err` as the latest error message.
    pub fn set_degraded(&self, err: impl Into<String>) {
        self.degraded.store(true, Ordering::Relaxed);
        if let Ok(mut guard) = self.last_error.write() {
            *guard = Some(err.into());
        }
    }

    /// Clears the degraded flag and latest error message.
    pub fn clear_degraded(&self) {
        self.degraded.store(false, Ordering::Relaxed);
        if let Ok(mut guard) = self.last_error.write() {
            *guard = None;
        }
    }

    /// Returns `true` when the agent is not currently marked degraded.
    pub fn is_healthy(&self) -> bool {
        !self.degraded.load(Ordering::Relaxed)
    }

    /// Captures a [`MetricsSnapshot`], resetting the rate baseline when at least 100ms has elapsed.
    pub fn snapshot(&self, force_offline: bool) -> MetricsSnapshot {
        let now = Instant::now();
        let events = self.events_total.load(Ordering::Relaxed);
        let alerts = self.alerts_total.load(Ordering::Relaxed);
        let dropped = self.dropped_alerts.load(Ordering::Relaxed);
        let parse_errors = self.parse_errors.load(Ordering::Relaxed);

        let (eps, alerts_per_min) = if let Ok(mut base) = self.rate_baseline.write() {
            let elapsed = now.duration_since(base.at).as_secs_f64();
            if elapsed >= 0.1 {
                let d_events = events.saturating_sub(base.events) as f64;
                let d_alerts = alerts.saturating_sub(base.alerts) as f64;
                base.at = now;
                base.events = events;
                base.alerts = alerts;
                (d_events / elapsed, (d_alerts / elapsed) * 60.0)
            } else {
                (0.0, 0.0)
            }
        } else {
            (0.0, 0.0)
        };

        let reported_status = if force_offline {
            ReportedStatus::Offline
        } else if self.degraded.load(Ordering::Relaxed) {
            ReportedStatus::Degraded
        } else {
            ReportedStatus::Healthy
        };

        MetricsSnapshot {
            uptime_secs: now.duration_since(self.started_at).as_secs(),
            reported_status,
            events_total: events,
            alerts_total: alerts,
            dropped_alerts: dropped,
            parse_errors,
            eps,
            alerts_per_min,
            format_counts: self
                .format_counts
                .read()
                .map(|m| m.clone())
                .unwrap_or_default(),
            schema_counts: self
                .schema_counts
                .read()
                .map(|m| m.clone())
                .unwrap_or_default(),
            last_error: self.last_error.read().ok().and_then(|g| g.clone()),
        }
    }
}

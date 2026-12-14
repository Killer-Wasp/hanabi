use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use hanabi_common::decode::{extract_observed_field_paths, extract_source_fingerprint};
use hanabi_common::dto::{AgentDiscoveredSource, LiveSampleEvent, ReportedStatus};
use serde_json::Value;

const MAX_SCHEMA_FIELDS: usize = 64;
const MAX_DISCOVERED_SOURCES: usize = 64;
const MAX_HOSTS_PER_SOURCE: usize = 10;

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
    /// Cumulative parse error counts keyed by classified schema.
    pub schema_parse_errors: HashMap<String, u64>,
    /// Observed events per second keyed by classified schema.
    pub schema_eps: HashMap<String, f64>,
    /// Sampled observed leaf field names keyed by classified schema.
    pub schema_fields: HashMap<String, Vec<String>>,
    /// Discovered telemetry sources observed by this agent.
    pub discovered_sources: Vec<AgentDiscoveredSource>,
    /// Most recent degraded error message, if any.
    pub last_error: Option<String>,
}

struct RateBaseline {
    at: Instant,
    events: u64,
    alerts: u64,
    schema_events: HashMap<String, u64>,
    source_events: HashMap<(String, String), u64>,
}

#[derive(Default)]
struct SourceAccum {
    hosts: BTreeSet<String>,
    vendor: Option<String>,
    product: Option<String>,
    events_total: u64,
    parse_errors: u64,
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
    schema_parse_errors: RwLock<HashMap<String, u64>>,
    schema_fields: RwLock<HashMap<String, BTreeSet<String>>>,
    discovered_sources: RwLock<HashMap<(String, String), SourceAccum>>,
    rate_baseline: RwLock<RateBaseline>,
    sample_tap_enabled: AtomicBool,
    sample_tap_cap_per_schema: AtomicUsize,
    sample_taps: RwLock<HashMap<String, VecDeque<LiveSampleEvent>>>,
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
            schema_parse_errors: RwLock::new(HashMap::new()),
            schema_fields: RwLock::new(HashMap::new()),
            discovered_sources: RwLock::new(HashMap::new()),
            rate_baseline: RwLock::new(RateBaseline {
                at: now,
                events: 0,
                alerts: 0,
                schema_events: HashMap::new(),
                source_events: HashMap::new(),
            }),
            sample_tap_enabled: AtomicBool::new(false),
            sample_tap_cap_per_schema: AtomicUsize::new(10),
            sample_taps: RwLock::new(HashMap::new()),
        }
    }

    /// Records a single evaluated event, updating format, schema, and parse-error counters.
    pub fn record_event(&self, format: &str, schema: &str, had_parse_error: bool) {
        self.events_total.fetch_add(1, Ordering::Relaxed);
        if had_parse_error {
            self.parse_errors.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut map) = self.schema_parse_errors.write() {
                *map.entry(schema.to_string()).or_insert(0) += 1;
            }
        }
        if let Ok(mut map) = self.format_counts.write() {
            *map.entry(format.to_string()).or_insert(0) += 1;
        }
        if let Ok(mut map) = self.schema_counts.write() {
            *map.entry(schema.to_string()).or_insert(0) += 1;
        }
    }

    /// Records an evaluated event along with sampled leaf fields and discovered source metadata.
    pub fn record_event_details(
        &self,
        format: &str,
        schema: &str,
        had_parse_error: bool,
        raw_json: &Value,
    ) {
        self.record_event(format, schema, had_parse_error);

        // Fast-path check: only extract leaf fields when the schema has room under MAX_SCHEMA_FIELDS.
        let needs_fields = self
            .schema_fields
            .read()
            .map(|m| {
                m.get(schema)
                    .map(|set| set.len() < MAX_SCHEMA_FIELDS)
                    .unwrap_or(true)
            })
            .unwrap_or(false);

        if needs_fields {
            let paths = extract_observed_field_paths(raw_json, MAX_SCHEMA_FIELDS);
            if !paths.is_empty()
                && let Ok(mut map) = self.schema_fields.write()
            {
                let set = map.entry(schema.to_string()).or_default();
                for p in paths {
                    if set.len() >= MAX_SCHEMA_FIELDS {
                        break;
                    }
                    set.insert(p);
                }
            }
        }

        let (host, vendor, product) = extract_source_fingerprint(raw_json, format, schema);
        if let Ok(mut sources) = self.discovered_sources.write() {
            let key = (schema.to_string(), format.to_string());
            if sources.contains_key(&key) || sources.len() < MAX_DISCOVERED_SOURCES {
                let entry = sources.entry(key).or_default();
                entry.events_total += 1;
                if had_parse_error {
                    entry.parse_errors += 1;
                }
                if entry.vendor.is_none() {
                    entry.vendor = vendor;
                }
                if entry.product.is_none() {
                    entry.product = product;
                }
                if let Some(h) = host
                    && entry.hosts.len() < MAX_HOSTS_PER_SOURCE
                {
                    entry.hosts.insert(h);
                }
            }
        }
    }

    /// Updates live sample tap enablement and per-schema ring buffer capacity.
    pub fn set_sample_tap(&self, enabled: bool, cap_per_schema: usize) {
        let clamped_cap = cap_per_schema.clamp(1, 100);
        self.sample_tap_cap_per_schema
            .store(clamped_cap, Ordering::Relaxed);
        self.sample_tap_enabled.store(enabled, Ordering::Relaxed);
        if !enabled && let Ok(mut taps) = self.sample_taps.write() {
            taps.clear();
        }
    }

    /// Returns `true` when bounded on-demand live sample tapping is currently enabled.
    pub fn is_sample_tap_enabled(&self) -> bool {
        self.sample_tap_enabled.load(Ordering::Relaxed)
    }

    /// Stores a captured live sample event inside the bounded per-schema ring buffer.
    pub fn record_sample_tap(&self, sample: LiveSampleEvent) {
        if !self.is_sample_tap_enabled() {
            return;
        }
        let cap = self
            .sample_tap_cap_per_schema
            .load(Ordering::Relaxed)
            .clamp(1, 100);
        if let Ok(mut taps) = self.sample_taps.write() {
            let queue = taps.entry(sample.schema.clone()).or_default();
            while queue.len() >= cap {
                queue.pop_front();
            }
            queue.push_back(sample);
        }
    }

    /// Drains up to `max_total` captured live sample events across schemas (newest first per schema).
    pub fn drain_sample_taps(&self, max_total: usize) -> Vec<LiveSampleEvent> {
        if max_total == 0 {
            return Vec::new();
        }
        let Ok(mut taps) = self.sample_taps.write() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for queue in taps.values_mut() {
            while let Some(item) = queue.pop_back() {
                out.push(item);
                if out.len() >= max_total {
                    return out;
                }
            }
        }
        out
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

        let schema_counts = self
            .schema_counts
            .read()
            .map(|m| m.clone())
            .unwrap_or_default();

        let (eps, alerts_per_min, schema_eps, source_eps) =
            if let Ok(mut base) = self.rate_baseline.write() {
                let elapsed = now.duration_since(base.at).as_secs_f64();
                if elapsed >= 0.1 {
                    let d_events = events.saturating_sub(base.events) as f64;
                    let d_alerts = alerts.saturating_sub(base.alerts) as f64;
                    let mut s_eps = HashMap::with_capacity(schema_counts.len());
                    for (schema, &count) in &schema_counts {
                        let prev = base.schema_events.get(schema).copied().unwrap_or(0);
                        let delta = count.saturating_sub(prev) as f64;
                        s_eps.insert(schema.clone(), delta / elapsed);
                    }
                    let mut src_eps = HashMap::new();
                    if let Ok(sources) = self.discovered_sources.read() {
                        for (k, accum) in sources.iter() {
                            let prev = base.source_events.get(k).copied().unwrap_or(0);
                            let delta = accum.events_total.saturating_sub(prev) as f64;
                            src_eps.insert(k.clone(), delta / elapsed);
                            base.source_events.insert(k.clone(), accum.events_total);
                        }
                    }
                    base.at = now;
                    base.events = events;
                    base.alerts = alerts;
                    base.schema_events = schema_counts.clone();
                    (
                        d_events / elapsed,
                        (d_alerts / elapsed) * 60.0,
                        s_eps,
                        src_eps,
                    )
                } else {
                    (0.0, 0.0, HashMap::new(), HashMap::new())
                }
            } else {
                (0.0, 0.0, HashMap::new(), HashMap::new())
            };

        let discovered_sources = self
            .discovered_sources
            .read()
            .map(|sources| {
                let mut list: Vec<AgentDiscoveredSource> = sources
                    .iter()
                    .map(|((schema, format), accum)| AgentDiscoveredSource {
                        schema: schema.clone(),
                        format: format.clone(),
                        hosts: accum.hosts.iter().cloned().collect(),
                        vendor: accum.vendor.clone(),
                        product: accum.product.clone(),
                        events_total: accum.events_total,
                        parse_errors: accum.parse_errors,
                        live_eps: source_eps
                            .get(&(schema.clone(), format.clone()))
                            .copied()
                            .unwrap_or(0.0),
                    })
                    .collect();
                list.sort_by_key(|a| std::cmp::Reverse(a.events_total));
                list
            })
            .unwrap_or_default();

        let schema_fields = self
            .schema_fields
            .read()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.clone(), v.iter().cloned().collect()))
                    .collect()
            })
            .unwrap_or_default();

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
            schema_counts,
            schema_parse_errors: self
                .schema_parse_errors
                .read()
                .map(|m| m.clone())
                .unwrap_or_default(),
            schema_eps,
            schema_fields,
            discovered_sources,
            last_error: self.last_error.read().ok().and_then(|g| g.clone()),
        }
    }
}

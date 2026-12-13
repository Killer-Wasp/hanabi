use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use arc_swap::ArcSwap;
use chrono::Utc;
use hanabi_common::decode::{
    build_hanabi_router_and_classifier, classify_schema, decode_log_line, extract_event_timestamp,
    field_matches_to_json,
};
use hanabi_common::dto::{AlertEvent, LiveSampleEvent, PipelineRoutingBundle, RuleBundleItem};
use rsigma_eval::{EvaluationResult, SchemaClassifier, SchemaRouter};
use rsigma_parser::{SigmaCollection, parse_sigma_yaml};
use serde_json::json;
use thiserror::Error;
use uuid::Uuid;

use crate::metrics::AgentMetrics;

/// Error returned when compiling a Sigma rule bundle fails.
#[derive(Debug, Error)]
pub enum EngineCompileError {
    /// One or more Sigma YAML rules failed syntax or semantic parsing.
    #[error("rule parse error: {0}")]
    Parse(String),
    /// Building the `rsigma` evaluation router failed.
    #[error("rule compile error: {0}")]
    Eval(String),
}

enum EngineMode {
    Stateless(SchemaRouter),
    Correlated(Mutex<SchemaRouter>),
}

/// Compiled `rsigma` router and rule lookup tables for a specific rule bundle ETag.
pub struct CompiledEngine {
    mode: EngineMode,
    classifier: SchemaClassifier,
    sigma_id_to_rule_id: HashMap<String, Uuid>,
    title_to_rule_id: HashMap<String, Uuid>,
    /// Rule bundle ETag represented by this compiled engine.
    pub rule_version: String,
    /// Whether Sigma correlation rules are enabled in this compiled engine.
    pub enable_correlation: bool,
}

impl CompiledEngine {
    /// Builds an empty [`CompiledEngine`] matching zero rules.
    pub fn empty(enable_correlation: bool) -> Self {
        let empty_coll = SigmaCollection::default();
        let (router, classifier) = build_hanabi_router_and_classifier(
            &empty_coll,
            enable_correlation,
            None,
        )
        .expect("empty router builds");
        Self {
            mode: if enable_correlation {
                EngineMode::Correlated(Mutex::new(router))
            } else {
                EngineMode::Stateless(router)
            },
            classifier,
            sigma_id_to_rule_id: HashMap::new(),
            title_to_rule_id: HashMap::new(),
            rule_version: String::new(),
            enable_correlation,
        }
    }

    /// Compiles `items` tagged with `etag` into a new [`CompiledEngine`] using default pipelines.
    ///
    /// # Errors
    ///
    /// Returns [`EngineCompileError`] if any rule YAML fails parsing or router compilation fails.
    pub fn compile(
        items: &[RuleBundleItem],
        etag: String,
        enable_correlation: bool,
    ) -> Result<Self, EngineCompileError> {
        Self::compile_with_routing(items, etag, enable_correlation, None)
    }

    /// Compiles `items` tagged with `etag` and optional `routing` into a new [`CompiledEngine`].
    ///
    /// # Errors
    ///
    /// Returns [`EngineCompileError`] if any rule YAML fails parsing or router compilation fails.
    pub fn compile_with_routing(
        items: &[RuleBundleItem],
        etag: String,
        enable_correlation: bool,
        routing: Option<&PipelineRoutingBundle>,
    ) -> Result<Self, EngineCompileError> {
        let mut combined = SigmaCollection::default();
        let mut sigma_id_to_rule_id = HashMap::with_capacity(items.len());
        let mut title_to_rule_id = HashMap::with_capacity(items.len());

        for item in items {
            let coll = parse_sigma_yaml(&item.yaml_content)
                .map_err(|e| EngineCompileError::Parse(format!("rule {}: {e}", item.id)))?
                .into_result()
                .map_err(|diags| {
                    let msg = diags
                        .into_iter()
                        .map(|d| d.to_string())
                        .collect::<Vec<_>>()
                        .join("; ");
                    EngineCompileError::Parse(format!("rule {}: {msg}", item.id))
                })?;
            sigma_id_to_rule_id.insert(item.sigma_id.clone(), item.id);
            for rule in &coll.rules {
                if let Some(ref sid) = rule.id {
                    sigma_id_to_rule_id.insert(sid.clone(), item.id);
                }
                title_to_rule_id.insert(rule.title.clone(), item.id);
            }
            for corr in &coll.correlations {
                if let Some(ref cid) = corr.id {
                    sigma_id_to_rule_id.insert(cid.clone(), item.id);
                }
                title_to_rule_id.insert(corr.title.clone(), item.id);
            }
            combined.rules.extend(coll.rules);
            combined.correlations.extend(coll.correlations);
            combined.filters.extend(coll.filters);
        }

        let (router, classifier) = build_hanabi_router_and_classifier(&combined, enable_correlation, routing)
            .map_err(|e| EngineCompileError::Eval(e.to_string()))?;

        Ok(Self {
            mode: if enable_correlation {
                EngineMode::Correlated(Mutex::new(router))
            } else {
                EngineMode::Stateless(router)
            },
            classifier,
            sigma_id_to_rule_id,
            title_to_rule_id,
            rule_version: etag,
            enable_correlation,
        })
    }

    /// Decodes a single raw log line, updates `metrics`, and returns any matching [`AlertEvent`]s.
    pub fn evaluate_line(&self, line: &str, metrics: &AgentMetrics) -> Vec<AlertEvent> {
        let Some(decoded) = decode_log_line(line) else {
            return Vec::new();
        };
        let detected_schema = classify_schema(&self.classifier, &decoded);
        metrics.record_event_details(
            decoded.detected_format,
            &detected_schema,
            decoded.had_parse_error,
            &decoded.raw_json,
        );

        let results: Vec<EvaluationResult> = match &self.mode {
            EngineMode::Stateless(router) => router
                .detect_batch(&[&decoded.event])
                .into_iter()
                .flatten()
                .collect(),
            EngineMode::Correlated(mutex) => match mutex.lock() {
                Ok(mut router) => router.route(&decoded.event).results,
                Err(_) => return Vec::new(),
            },
        };

        let capture_tap = metrics.is_sample_tap_enabled();
        let event_ts = if results.is_empty() {
            Utc::now()
        } else {
            extract_event_timestamp(&decoded.raw_json)
        };
        let mut alerts = Vec::with_capacity(results.len());
        let mut tap_titles = Vec::new();
        let mut tap_fields = serde_json::Map::new();

        for res in results {
            let Some(rule_id) = res
                .header
                .rule_id
                .as_ref()
                .and_then(|sid| self.sigma_id_to_rule_id.get(sid))
                .copied()
                .or_else(|| self.title_to_rule_id.get(&res.header.rule_title).copied())
            else {
                continue;
            };

            let matched_fields = if let Some(det) = res.as_detection() {
                field_matches_to_json(&det.matched_fields)
            } else if let Some(corr) = res.as_correlation() {
                json!({
                    "correlation_type": format!("{:?}", corr.correlation_type),
                    "group_key": corr.group_key,
                    "aggregated_value": corr.aggregated_value,
                    "timespan_secs": corr.timespan_secs,
                })
            } else {
                json!({})
            };

            if capture_tap {
                tap_titles.push(res.header.rule_title.clone());
                if let serde_json::Value::Object(ref obj) = matched_fields {
                    for (k, v) in obj {
                        tap_fields.insert(k.clone(), v.clone());
                    }
                }
            }

            alerts.push(AlertEvent {
                rule_id,
                rule_title: res.header.rule_title,
                severity: res
                    .header
                    .level
                    .map(|l| l.as_str().to_string())
                    .unwrap_or_else(|| "medium".to_string()),
                detected_format: decoded.detected_format.to_string(),
                detected_schema: detected_schema.clone(),
                matched_fields,
                raw_event: decoded.raw_json.clone(),
                event_ts,
            });
        }

        if capture_tap {
            let raw_line = truncate_utf8(line.trim(), 8192);
            metrics.record_sample_tap(LiveSampleEvent {
                schema: detected_schema,
                format: decoded.detected_format.to_string(),
                raw_line,
                decoded_json: decoded.raw_json,
                matched_rule_titles: tap_titles,
                matched_fields: serde_json::Value::Object(tap_fields),
                captured_at: Utc::now(),
            });
        }

        metrics.record_alerts(alerts.len() as u64);
        alerts
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

type CachedBundle = (String, Vec<RuleBundleItem>, Option<PipelineRoutingBundle>);

/// Thread-safe handle supporting lock-free reads and atomic rule-bundle hot-reloads.
#[derive(Clone)]
pub struct EngineHandle {
    active: Arc<ArcSwap<CompiledEngine>>,
    last_bundle: Arc<RwLock<Option<CachedBundle>>>,
}

impl EngineHandle {
    /// Creates an [`EngineHandle`] initialized with an empty engine.
    pub fn new(enable_correlation: bool) -> Self {
        Self {
            active: Arc::new(ArcSwap::from_pointee(CompiledEngine::empty(
                enable_correlation,
            ))),
            last_bundle: Arc::new(RwLock::new(None)),
        }
    }

    /// Returns the rule bundle ETag of the currently active engine.
    pub fn current_rule_version(&self) -> String {
        self.active.load().rule_version.clone()
    }

    /// Returns whether correlation evaluation is enabled on the active engine.
    pub fn correlation_enabled(&self) -> bool {
        self.active.load().enable_correlation
    }

    /// Evaluates a single raw log line against the currently active engine.
    pub fn evaluate_line(&self, line: &str, metrics: &AgentMetrics) -> Vec<AlertEvent> {
        let guard = self.active.load();
        guard.evaluate_line(line, metrics)
    }

    /// Compiles `items` with default pipelines and atomically swaps the active engine on success.
    ///
    /// # Errors
    ///
    /// Returns [`EngineCompileError`] without replacing the active engine if compilation fails.
    pub fn reload_bundle(
        &self,
        etag: String,
        items: Vec<RuleBundleItem>,
        enable_correlation: bool,
    ) -> Result<(), EngineCompileError> {
        self.reload_bundle_with_routing(etag, items, enable_correlation, None)
    }

    /// Compiles `items` with optional `pipeline_routing` and atomically swaps the active engine.
    ///
    /// # Errors
    ///
    /// Returns [`EngineCompileError`] without replacing the active engine if compilation fails.
    pub fn reload_bundle_with_routing(
        &self,
        etag: String,
        items: Vec<RuleBundleItem>,
        enable_correlation: bool,
        pipeline_routing: Option<PipelineRoutingBundle>,
    ) -> Result<(), EngineCompileError> {
        let compiled = CompiledEngine::compile_with_routing(
            &items,
            etag.clone(),
            enable_correlation,
            pipeline_routing.as_ref(),
        )?;
        if let Ok(mut guard) = self.last_bundle.write() {
            *guard = Some((etag, items, pipeline_routing));
        }
        self.active.store(Arc::new(compiled));
        Ok(())
    }

    /// Recompiles the last cached rule bundle with the updated `enable_correlation` flag.
    ///
    /// # Errors
    ///
    /// Returns [`EngineCompileError`] if recompiling the cached rule bundle fails.
    pub fn recompile_for_correlation(
        &self,
        enable_correlation: bool,
    ) -> Result<(), EngineCompileError> {
        let cached = self.last_bundle.read().ok().and_then(|g| g.clone());
        match cached {
            Some((etag, items, routing)) => {
                let compiled = CompiledEngine::compile_with_routing(
                    &items,
                    etag,
                    enable_correlation,
                    routing.as_ref(),
                )?;
                self.active.store(Arc::new(compiled));
                Ok(())
            }
            None => {
                self.active
                    .store(Arc::new(CompiledEngine::empty(enable_correlation)));
                Ok(())
            }
        }
    }
}

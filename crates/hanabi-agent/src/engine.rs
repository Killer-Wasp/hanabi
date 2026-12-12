use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use arc_swap::ArcSwap;
use hanabi_common::decode::{
    build_hanabi_router, classify_schema, decode_log_line, extract_event_timestamp,
    field_matches_to_json,
};
use hanabi_common::dto::{AlertEvent, RuleBundleItem};
use rsigma_eval::{EvaluationResult, SchemaClassifier, SchemaRouter};
use rsigma_parser::{SigmaCollection, parse_sigma_yaml};
use thiserror::Error;
use uuid::Uuid;

use crate::metrics::AgentMetrics;

#[derive(Debug, Error)]
pub enum EngineCompileError {
    #[error("rule parse error: {0}")]
    Parse(String),
    #[error("rule compile error: {0}")]
    Eval(String),
}

enum EngineMode {
    Stateless(SchemaRouter),
    Correlated(Mutex<SchemaRouter>),
}

pub struct CompiledEngine {
    mode: EngineMode,
    classifier: SchemaClassifier,
    sigma_id_to_rule_id: HashMap<String, Uuid>,
    title_to_rule_id: HashMap<String, Uuid>,
    pub rule_version: String,
    pub enable_correlation: bool,
}

impl CompiledEngine {
    pub fn empty(enable_correlation: bool) -> Self {
        let empty_coll = SigmaCollection::default();
        let router =
            build_hanabi_router(&empty_coll, enable_correlation).expect("empty router builds");
        Self {
            mode: if enable_correlation {
                EngineMode::Correlated(Mutex::new(router))
            } else {
                EngineMode::Stateless(router)
            },
            classifier: SchemaClassifier::builtin(),
            sigma_id_to_rule_id: HashMap::new(),
            title_to_rule_id: HashMap::new(),
            rule_version: String::new(),
            enable_correlation,
        }
    }

    pub fn compile(
        items: &[RuleBundleItem],
        etag: String,
        enable_correlation: bool,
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

        let router = build_hanabi_router(&combined, enable_correlation)
            .map_err(|e| EngineCompileError::Eval(e.to_string()))?;

        Ok(Self {
            mode: if enable_correlation {
                EngineMode::Correlated(Mutex::new(router))
            } else {
                EngineMode::Stateless(router)
            },
            classifier: SchemaClassifier::builtin(),
            sigma_id_to_rule_id,
            title_to_rule_id,
            rule_version: etag,
            enable_correlation,
        })
    }

    pub fn evaluate_line(&self, line: &str, metrics: &AgentMetrics) -> Vec<AlertEvent> {
        let Some(decoded) = decode_log_line(line) else {
            return Vec::new();
        };
        let detected_schema = classify_schema(&self.classifier, &decoded);
        metrics.record_event(
            decoded.detected_format,
            &detected_schema,
            decoded.had_parse_error,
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

        if results.is_empty() {
            return Vec::new();
        }

        let event_ts = extract_event_timestamp(&decoded.raw_json);
        let mut alerts = Vec::with_capacity(results.len());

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

            let matched_fields = match res.as_detection() {
                Some(det) => field_matches_to_json(&det.matched_fields),
                None => serde_json::json!({}),
            };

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

        metrics.record_alerts(alerts.len() as u64);
        alerts
    }
}

type CachedBundle = (String, Vec<RuleBundleItem>);

#[derive(Clone)]
pub struct EngineHandle {
    active: Arc<ArcSwap<CompiledEngine>>,
    last_bundle: Arc<RwLock<Option<CachedBundle>>>,
}

impl EngineHandle {
    pub fn new(enable_correlation: bool) -> Self {
        Self {
            active: Arc::new(ArcSwap::from_pointee(CompiledEngine::empty(
                enable_correlation,
            ))),
            last_bundle: Arc::new(RwLock::new(None)),
        }
    }

    pub fn current_rule_version(&self) -> String {
        self.active.load().rule_version.clone()
    }

    pub fn evaluate_line(&self, line: &str, metrics: &AgentMetrics) -> Vec<AlertEvent> {
        let guard = self.active.load();
        guard.evaluate_line(line, metrics)
    }

    pub fn reload_bundle(
        &self,
        etag: String,
        items: Vec<RuleBundleItem>,
        enable_correlation: bool,
    ) -> Result<(), EngineCompileError> {
        let compiled = CompiledEngine::compile(&items, etag.clone(), enable_correlation)?;
        if let Ok(mut guard) = self.last_bundle.write() {
            *guard = Some((etag, items));
        }
        self.active.store(Arc::new(compiled));
        Ok(())
    }

    pub fn recompile_for_correlation(
        &self,
        enable_correlation: bool,
    ) -> Result<(), EngineCompileError> {
        let cached = self
            .last_bundle
            .read()
            .ok()
            .and_then(|g| g.clone());
        match cached {
            Some((etag, items)) => {
                let compiled = CompiledEngine::compile(&items, etag, enable_correlation)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn rule_item(id: Uuid, yaml: &str) -> RuleBundleItem {
        RuleBundleItem {
            id,
            sigma_id: id.to_string(),
            yaml_content: yaml.to_string(),
            version: 1,
        }
    }

    #[test]
    fn hot_reload_swaps_atomically_and_invalid_bundle_keeps_previous_engine() {
        let handle = EngineHandle::new(false);
        let metrics = AgentMetrics::new();
        let id1 = Uuid::new_v4();
        let yaml1 = format!(
            "title: Whoami Test\nid: {id1}\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    CommandLine|contains: whoami\n  condition: sel\nlevel: medium\n"
        );

        handle
            .reload_bundle("v1".into(), vec![rule_item(id1, &yaml1)], false)
            .unwrap();
        assert_eq!(handle.current_rule_version(), "v1");

        let log = r#"{"ecs":{"version":"8.11"},"host":{"name":"h1","os":{"type":"windows"}},"process":{"command_line":"whoami"}}"#;
        assert_eq!(handle.evaluate_line(log, &metrics).len(), 1);

        // Invalid bundle must error and leave v1 active.
        let bad_yaml = "title: [unclosed";
        assert!(
            handle
                .reload_bundle("v2".into(), vec![rule_item(id1, bad_yaml)], false)
                .is_err()
        );
        let bad_regex = "title: Bad Regex\nlogsource:\n  product: windows\ndetection:\n  sel:\n    CommandLine|re: '[unclosed'\n  condition: sel\n";
        assert!(
            handle
                .reload_bundle("v2".into(), vec![rule_item(id1, bad_regex)], false)
                .is_err()
        );
        assert_eq!(handle.current_rule_version(), "v1");
        assert_eq!(handle.evaluate_line(log, &metrics).len(), 1);

        // Toggle correlation mode live using cached bundle.
        handle.recompile_for_correlation(true).unwrap();
        assert!(handle.active.load().enable_correlation);
        assert_eq!(handle.evaluate_line(log, &metrics).len(), 1);
    }
}

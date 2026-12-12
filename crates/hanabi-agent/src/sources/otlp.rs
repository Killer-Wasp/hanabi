use serde::Deserialize;
use serde_json::{Map, Value};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum OtlpError {
    #[error("invalid OTLP JSON payload: {0}")]
    InvalidJson(#[from] serde_json::Error),
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExportLogsRequest {
    #[serde(default)]
    resource_logs: Vec<ResourceLogs>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResourceLogs {
    #[serde(default)]
    resource: Option<Resource>,
    #[serde(default)]
    scope_logs: Vec<ScopeLogs>,
}

#[derive(Debug, Deserialize)]
struct Resource {
    #[serde(default)]
    attributes: Vec<KeyValue>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScopeLogs {
    #[serde(default)]
    log_records: Vec<LogRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogRecord {
    #[serde(default)]
    time_unix_nano: Option<Value>,
    #[serde(default)]
    severity_text: Option<String>,
    #[serde(default)]
    body: Option<AnyValue>,
    #[serde(default)]
    attributes: Vec<KeyValue>,
}

#[derive(Debug, Deserialize)]
struct KeyValue {
    key: String,
    #[serde(default)]
    value: Option<AnyValue>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AnyValue {
    string_value: Option<String>,
    bool_value: Option<bool>,
    int_value: Option<Value>,
    double_value: Option<f64>,
    array_value: Option<ArrayValue>,
    kvlist_value: Option<KeyValueList>,
}

#[derive(Debug, Deserialize)]
struct ArrayValue {
    #[serde(default)]
    values: Vec<AnyValue>,
}

#[derive(Debug, Deserialize)]
struct KeyValueList {
    #[serde(default)]
    values: Vec<KeyValue>,
}

fn any_value_to_json(av: &AnyValue) -> Value {
    if let Some(ref s) = av.string_value {
        return Value::String(s.clone());
    }
    if let Some(b) = av.bool_value {
        return Value::Bool(b);
    }
    if let Some(ref i) = av.int_value {
        if let Some(n) = i.as_i64() {
            return Value::Number(n.into());
        }
        if let Some(s) = i.as_str()
            && let Ok(n) = s.parse::<i64>()
        {
            return Value::Number(n.into());
        }
        return i.clone();
    }
    if let Some(d) = av.double_value
        && let Some(num) = serde_json::Number::from_f64(d)
    {
        return Value::Number(num);
    }
    if let Some(ref arr) = av.array_value {
        return Value::Array(arr.values.iter().map(any_value_to_json).collect());
    }
    if let Some(ref kvl) = av.kvlist_value {
        let mut map = Map::new();
        for kv in &kvl.values {
            if let Some(ref v) = kv.value {
                map.insert(kv.key.clone(), any_value_to_json(v));
            }
        }
        return Value::Object(map);
    }
    Value::Null
}

fn insert_dotted_key(map: &mut Map<String, Value>, dotted_key: &str, val: Value) {
    let mut parts = dotted_key.split('.').peekable();
    let mut cur = map;
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            cur.insert(part.to_string(), val);
            return;
        }
        let entry = cur
            .entry(part.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            *entry = Value::Object(Map::new());
        }
        cur = entry.as_object_mut().expect("ensured object");
    }
}

pub fn extract_otlp_json_logs(bytes: &[u8]) -> Result<Vec<String>, OtlpError> {
    let parsed: ExportLogsRequest = serde_json::from_slice(bytes)?;
    let mut lines = Vec::new();

    for rl in parsed.resource_logs {
        let mut base = Map::new();
        if let Some(ref res) = rl.resource {
            for kv in &res.attributes {
                if let Some(ref v) = kv.value {
                    insert_dotted_key(&mut base, &kv.key, any_value_to_json(v));
                }
            }
        }

        for sl in rl.scope_logs {
            for rec in sl.log_records {
                let mut ev = base.clone();

                if let Some(ref sev) = rec.severity_text {
                    insert_dotted_key(&mut ev, "log.level", Value::String(sev.clone()));
                }

                if let Some(ref ts) = rec.time_unix_nano {
                    let nanos_opt = ts
                        .as_i64()
                        .or_else(|| ts.as_str().and_then(|s| s.parse::<i64>().ok()));
                    if let Some(nanos) = nanos_opt {
                        let secs = nanos.div_euclid(1_000_000_000);
                        let rem_nanos = nanos.rem_euclid(1_000_000_000) as u32;
                        if let Some(dt) = chrono::DateTime::from_timestamp(secs, rem_nanos) {
                            ev.insert("@timestamp".to_string(), Value::String(dt.to_rfc3339()));
                        }
                    }
                }

                for kv in &rec.attributes {
                    if let Some(ref v) = kv.value {
                        insert_dotted_key(&mut ev, &kv.key, any_value_to_json(v));
                    }
                }

                if let Some(ref body) = rec.body {
                    let body_val = any_value_to_json(body);
                    match body_val {
                        Value::String(ref s) => {
                            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(s) {
                                for (k, v) in obj {
                                    ev.insert(k, v);
                                }
                            } else {
                                ev.entry("message").or_insert(body_val);
                            }
                        }
                        Value::Object(obj) => {
                            for (k, v) in obj {
                                ev.insert(k, v);
                            }
                        }
                        other => {
                            ev.insert("body".to_string(), other);
                        }
                    }
                }

                if let Ok(line) = serde_json::to_string(&Value::Object(ev)) {
                    lines.push(line);
                }
            }
        }
    }

    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hanabi_common::decode::{build_hanabi_router, classify_schema, decode_log_line};
    use rsigma_eval::SchemaClassifier;
    use rsigma_parser::parse_sigma_yaml;

    #[test]
    fn extracts_otlp_logs_fixture_and_matches_ecs_windows_rule() {
        let fixture = include_bytes!("../../../../fixtures/otlp-logs.json");
        let lines = extract_otlp_json_logs(fixture).unwrap();
        assert_eq!(lines.len(), 2);

        let decoded = decode_log_line(&lines[0]).unwrap();
        assert_eq!(decoded.detected_format, "json");
        let schema = classify_schema(&SchemaClassifier::builtin(), &decoded);
        assert_eq!(schema, "ecs_windows");

        let ps_rule = include_str!("../../../../rules/euc-windows/powershell_encoded_command.yml");
        let coll = parse_sigma_yaml(ps_rule).unwrap();
        let router = build_hanabi_router(&coll, false).unwrap();
        let hits = router.detect_batch(&[&decoded.event]);
        assert_eq!(hits[0].len(), 1);
    }
}

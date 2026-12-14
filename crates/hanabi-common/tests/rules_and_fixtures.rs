use std::fs;
use std::path::PathBuf;

use hanabi_common::decode::{build_hanabi_router, classify_schema, decode_log_line};
use rsigma_eval::SchemaClassifier;
use rsigma_parser::lint::{Severity, lint_yaml_str};
use rsigma_parser::{SigmaCollection, parse_sigma_yaml};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn load_all_rules() -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let rules_dir = repo_root().join("rules");
    for pack in fs::read_dir(&rules_dir).unwrap() {
        let pack_path = pack.unwrap().path();
        if !pack_path.is_dir() {
            continue;
        }
        for entry in fs::read_dir(&pack_path).unwrap() {
            let p = entry.unwrap().path();
            if matches!(p.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")) {
                let yaml = fs::read_to_string(&p).unwrap();
                out.push((p, yaml));
            }
        }
    }
    out
}

#[test]
fn all_bundled_rules_parse_and_lint_without_errors() {
    let rules = load_all_rules();
    assert_eq!(rules.len(), 11);

    let mut combined = SigmaCollection::default();
    for (path, yaml) in &rules {
        let warnings = lint_yaml_str(yaml);
        let errors: Vec<_> = warnings
            .iter()
            .filter(|w| w.severity == Severity::Error)
            .collect();
        assert!(
            errors.is_empty(),
            "lint errors in {}: {:?}",
            path.display(),
            errors
        );

        let coll = parse_sigma_yaml(yaml)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        combined.rules.extend(coll.rules);
    }

    let router = build_hanabi_router(&combined, false).unwrap();
    assert_eq!(router.detection_rule_count(), 11);
}

#[test]
fn bundled_rules_match_all_fixture_streams_and_tolerate_malformed() {
    let mut combined = SigmaCollection::default();
    for (_, yaml) in load_all_rules() {
        let coll = parse_sigma_yaml(&yaml).unwrap();
        combined.rules.extend(coll.rules);
    }
    let router = build_hanabi_router(&combined, false).unwrap();
    let classifier = SchemaClassifier::builtin();

    let eval_fixture = |name: &str| -> Vec<(String, String, Vec<String>)> {
        let text = fs::read_to_string(repo_root().join("fixtures").join(name)).unwrap();
        text.lines()
            .filter_map(|line| {
                let decoded = decode_log_line(line)?;
                let schema = classify_schema(&classifier, &decoded);
                let hits = router
                    .detect_batch(&[&decoded.event])
                    .into_iter()
                    .flatten()
                    .map(|r| r.header.rule_title)
                    .collect();
                Some((decoded.detected_format.to_string(), schema, hits))
            })
            .collect()
    };

    let beats = eval_fixture("beats-windows.ndjson");
    assert_eq!(beats.len(), 5);
    assert_eq!(beats[0].1, "ecs_windows");
    assert!(
        beats[0]
            .2
            .contains(&"Suspicious Encoded PowerShell Command".to_string())
    );
    assert!(
        beats[1]
            .2
            .contains(&"Whoami Process Reconnaissance".to_string())
    );
    assert!(
        beats[2]
            .2
            .contains(&"Certutil Remote File Download".to_string())
    );
    assert!(
        beats[3]
            .2
            .contains(&"LSASS Memory Credential Dump Attempt".to_string())
    );
    assert!(beats[4].2.is_empty());

    let cef = eval_fixture("cef-firewall.log");
    assert_eq!(cef.len(), 3);
    assert_eq!(cef[0].0, "cef");
    assert_eq!(cef[0].1, "cef");
    assert!(
        cef[0]
            .2
            .contains(&"CEF High Severity Intrusion Alert".to_string())
    );
    assert!(
        cef[1]
            .2
            .contains(&"CEF High Severity Intrusion Alert".to_string())
    );
    assert!(cef[2].2.is_empty());

    let syslog = eval_fixture("linux-syslog.log");
    assert_eq!(syslog.len(), 3);
    assert_eq!(syslog[0].0, "syslog");
    assert!(
        syslog[0]
            .2
            .contains(&"Linux SSH Authentication Failure".to_string())
    );
    assert!(
        syslog[1]
            .2
            .contains(&"Linux Sudoers Configuration Tampering".to_string())
    );
    assert!(syslog[2].2.is_empty());

    let ct = eval_fixture("cloudtrail.ndjson");
    assert_eq!(ct.len(), 3);
    assert_eq!(ct[0].1, "aws_cloudtrail");
    assert!(
        ct[0]
            .2
            .contains(&"AWS Root Account Console Login".to_string())
    );
    assert!(
        ct[1]
            .2
            .contains(&"AWS CloudTrail Logging Stopped".to_string())
    );
    assert!(ct[2].2.is_empty());

    let malformed_text = fs::read_to_string(repo_root().join("fixtures/malformed.log")).unwrap();
    let decoded_malformed: Vec<_> = malformed_text.lines().filter_map(decode_log_line).collect();
    assert_eq!(decoded_malformed.len(), 4);
    assert!(decoded_malformed[0].had_parse_error);
    assert!(!decoded_malformed[1].had_parse_error);
    assert!(!decoded_malformed[2].had_parse_error);
    assert!(!decoded_malformed[3].had_parse_error);
}

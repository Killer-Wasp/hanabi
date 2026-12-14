use hanabi_common::dto::{PipelineBundleItem, PipelineRoutingBundle, RuleBundleItem};
use hanabi_server::db::rules::{compute_bundle_etag, compute_rules_etag};
use uuid::Uuid;

#[test]
fn etag_is_deterministic_and_changes_on_version_bump() {
    let id1 = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
    let id2 = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();

    let a = vec![
        RuleBundleItem {
            id: id2,
            sigma_id: "b".into(),
            yaml_content: "".into(),
            version: 1,
        },
        RuleBundleItem {
            id: id1,
            sigma_id: "a".into(),
            yaml_content: "".into(),
            version: 1,
        },
    ];
    let b = vec![
        RuleBundleItem {
            id: id1,
            sigma_id: "a".into(),
            yaml_content: "".into(),
            version: 1,
        },
        RuleBundleItem {
            id: id2,
            sigma_id: "b".into(),
            yaml_content: "".into(),
            version: 1,
        },
    ];
    assert_eq!(compute_rules_etag(&a), compute_rules_etag(&b));

    let c = vec![
        RuleBundleItem {
            id: id1,
            sigma_id: "a".into(),
            yaml_content: "".into(),
            version: 2,
        },
        RuleBundleItem {
            id: id2,
            sigma_id: "b".into(),
            yaml_content: "".into(),
            version: 1,
        },
    ];
    assert_ne!(compute_rules_etag(&a), compute_rules_etag(&c));

    let routing1 = PipelineRoutingBundle {
        pipelines: vec![PipelineBundleItem {
            id: id1,
            name: "p1".into(),
            description: String::new(),
            yaml_content: "".into(),
            priority: 10,
            version: 1,
        }],
        bindings: Vec::new(),
        default_pipelines: Vec::new(),
        aliases: Default::default(),
        version: 1,
        schema_yaml: None,
    };
    let mut routing2 = routing1.clone();
    routing2.version = 2;
    assert_ne!(
        compute_bundle_etag(&a, Some(&routing1)),
        compute_bundle_etag(&a, Some(&routing2))
    );
}

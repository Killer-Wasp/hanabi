use rsigma_eval::SchemaClassifier;
use rsigma_eval::schema::{SchemaError, SchemaPredicate, SchemaSignature, parse_schema_config};

/// Platform-editable copy of the shipped RSigma log schema signatures.
pub const BUILTIN_SCHEMA_YAML: &str = include_str!("schema_signatures.yml");

/// Compiles the configured YAML, or selects the stock classifier for an unconfigured agent.
///
/// # Errors
///
/// Returns a schema error if the configuration contains invalid signatures or routing settings.
pub fn schema_classifier(yaml: Option<&str>) -> Result<SchemaClassifier, SchemaError> {
    let Some(yaml) = yaml else {
        return Ok(SchemaClassifier::builtin());
    };
    let (mut signatures, routing) = parse_schema_config(yaml)?;
    if routing.is_some() {
        return Err(SchemaError::Parse(
            "configure routing in Pipelines and put signatures under 'schemas'".to_owned(),
        ));
    }
    if signatures.is_empty() {
        return Err(SchemaError::Parse(
            "add at least one signature under 'schemas'".to_owned(),
        ));
    }
    for signature in &signatures {
        if signature.name.trim().is_empty()
            || signature.name.trim() != signature.name
            || !signature
                .name
                .bytes()
                .enumerate()
                .all(|(index, byte)| {
                    byte.is_ascii_alphanumeric() && (index > 0 || !byte.is_ascii_digit())
                        || index == 0 && byte == b'_' 
                        || index > 0 && byte == b'_' 
                })
        {
            return Err(SchemaError::Parse(
                "schema names must be identifiers without surrounding whitespace".to_owned(),
            ));
        }
        if matches!(signature.name.as_str(), "generic_json" | "syslog" | "unknown") {
            return Err(SchemaError::Parse(format!(
                "'{}' is reserved for fallback classification",
                signature.name
            )));
        }
        if signature.predicates.is_empty() {
            return Err(SchemaError::Parse(format!(
                "schema '{}' needs at least one match condition",
                signature.name
            )));
        }
        if signature.specificity == 0 {
            return Err(SchemaError::Parse(format!(
                "schema '{}' cannot use reserved fallback specificity 0",
                signature.name
            )));
        }
    }
    signatures.push(SchemaSignature {
        name: "generic_json".to_owned(),
        specificity: 0,
        predicates: vec![SchemaPredicate::HasAnyField],
    });
    Ok(SchemaClassifier::new(signatures))
}

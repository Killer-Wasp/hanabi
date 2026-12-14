use std::io::Read;

use flate2::read::GzDecoder;
use serde_json::Value;
use thiserror::Error;

/// Errors returned when unwrapping raw or gzipped ingest payloads.
#[derive(Debug, Error)]
pub enum EnvelopeError {
    /// Decompressing a gzip-framed payload failed.
    #[error("failed to gunzip payload: {0}")]
    Gzip(#[from] std::io::Error),
    /// Decompressed bytes were not valid UTF-8.
    #[error("payload is not valid UTF-8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

/// Unwraps raw, NDJSON, JSON-array, or gzip-compressed byte payloads into individual log lines.
///
/// # Errors
///
/// Returns [`EnvelopeError`] if gzip decompression or UTF-8 decoding fails.
pub fn unwrap_payload(bytes: &[u8]) -> Result<Vec<String>, EnvelopeError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    let raw_text = if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        let mut decoder = GzDecoder::new(bytes);
        let mut buf = Vec::new();
        decoder.read_to_end(&mut buf)?;
        String::from_utf8(buf)?
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };

    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if trimmed.starts_with('[')
        && let Ok(Value::Array(items)) = serde_json::from_str::<Value>(trimmed)
    {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            if let Ok(line) = serde_json::to_string(&item) {
                out.push(line);
            }
        }
        return Ok(out);
    }

    Ok(raw_text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

use std::io::Read;

use flate2::read::GzDecoder;
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EnvelopeError {
    #[error("failed to gunzip payload: {0}")]
    Gzip(#[from] std::io::Error),
    #[error("payload is not valid UTF-8: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn unwraps_ndjson_and_json_arrays_with_or_without_gzip() {
        let ndjson = b"{\"a\":1}\n\n{\"a\":2}\n";
        assert_eq!(unwrap_payload(ndjson).unwrap(), vec!["{\"a\":1}", "{\"a\":2}"]);

        let gz_ndjson = gzip_bytes(ndjson);
        assert_eq!(
            unwrap_payload(&gz_ndjson).unwrap(),
            vec!["{\"a\":1}", "{\"a\":2}"]
        );

        let arr = br#"[{"x":1},{"x":2}]"#;
        assert_eq!(unwrap_payload(arr).unwrap(), vec!["{\"x\":1}", "{\"x\":2}"]);

        let gz_arr = gzip_bytes(arr);
        assert_eq!(
            unwrap_payload(&gz_arr).unwrap(),
            vec!["{\"x\":1}", "{\"x\":2}"]
        );

        assert!(unwrap_payload(b"   \n ").unwrap().is_empty());
    }
}

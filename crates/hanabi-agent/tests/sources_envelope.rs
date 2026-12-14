use std::io::Write;

use flate2::Compression;
use flate2::write::GzEncoder;
use hanabi_agent::sources::envelope::unwrap_payload;

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

#[test]
fn unwraps_ndjson_and_json_arrays_with_or_without_gzip() {
    let ndjson = b"{\"a\":1}\n\n{\"a\":2}\n";
    assert_eq!(
        unwrap_payload(ndjson).unwrap(),
        vec!["{\"a\":1}", "{\"a\":2}"]
    );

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

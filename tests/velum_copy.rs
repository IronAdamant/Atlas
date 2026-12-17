use std::fs;
use std::path::Path;

use atlas::types::VELUM_EXPECTED_STAMP;
use atlas::velum::crypto::{hex_encode, sha256_hex, Sha256};

fn normalize_crlf(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

#[test]
fn embedded_velum_copy_matches_expected_sha256_stamp() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let velum_dir = manifest_dir.join("src/velum");

    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    for entry_res in fs::read_dir(&velum_dir).expect("read src/velum") {
        let entry = entry_res.expect("dir entry");
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".rs") {
            continue;
        }
        let raw = fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        entries.push((name.to_string(), raw));
    }

    assert_eq!(
        entries.len(),
        32,
        "expected 32 .rs files in src/velum (mod.rs + 31 velum core modules)"
    );

    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut combined = Sha256::new();
    for (name, raw) in &entries {
        let normalized = normalize_crlf(raw);
        let file_hash = sha256_hex(&normalized);
        combined.update(name.as_bytes());
        combined.update(b"\0");
        combined.update(file_hash.as_bytes());
        combined.update(b"\n");
    }
    let actual_stamp = hex_encode(&combined.finalize());

    assert_eq!(
        actual_stamp, VELUM_EXPECTED_STAMP,
        "src/velum/*.rs stamp mismatch: actual={actual_stamp}, expected={VELUM_EXPECTED_STAMP}"
    );
}

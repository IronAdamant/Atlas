//! Prompt-injection defanging, JSON-safe stored-data fencing, compact truncation
//! graph-integrity pruning, and strict numeric parameter validation for CLI & MCP.
//!
//! Pure `std` with zero external crates and zero `unsafe` code.

use std::collections::HashSet;

use crate::velum::compact::truncate_utf8;
pub use crate::velum::fence::defang_prompt_sentinels;
use crate::velum::fence::{defang_stored_data, fence_stored_data};
use crate::velum::json::JsonValue;

/// Recursively defangs prompt sentinels in every string key and value of `val`.
pub fn defang_json_value(val: &mut JsonValue) {
    match val {
        JsonValue::Str(s) => {
            if s.contains('<') {
                *s = defang_prompt_sentinels(s);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                defang_json_value(item);
            }
        }
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                if k.contains('<') {
                    *k = defang_prompt_sentinels(k);
                }
                defang_json_value(v);
            }
        }
        _ => {}
    }
}

/// Neutralises every case-insensitive `stored-data` token (including tokens split by invisible
/// Unicode characters) inside a serialized RFC 8259 JSON string via `velum::fence::defang_stored_data`
/// (`stored_data`), keeping inner JSON 100% valid and immune to breakout after JSON decoding.
pub fn defang_json_stored_data(json_text: &str) -> String {
    defang_stored_data(json_text)
}

/// Defangs prompt sentinels and wraps Markdown/text resource output in `<stored-data>`.
pub fn fence_markdown_output(md: &str) -> String {
    fence_stored_data(&defang_prompt_sentinels(md))
}

/// Defangs prompt sentinels and wraps JSON resource output in `<stored-data>` using
/// Velum 0.3.6 JSON-safe `stored_data` neutralisation so inner text stays valid RFC 8259 JSON.
pub fn fence_json_resource(mut val: JsonValue) -> String {
    defang_json_value(&mut val);
    let serialized = defang_json_stored_data(&val.to_json_pretty());
    fence_stored_data(&serialized)
}

/// UTF-8-safe string shrinker capping a string to `max_bytes` with a trailing `"..."`.
pub fn cap_utf8_string(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    if max_bytes <= 3 {
        return truncate_utf8(s, max_bytes).to_string();
    }
    format!("{}...", truncate_utf8(s, max_bytes - 3))
}

/// Trims oversized `rationale`/`context`/`summary` fields inside nested objects before
/// compact array-level truncation runs so oversized rationales never force `nodes` to be
/// emptied while `edges` survive. Returns `true` if any string field was shortened.
pub fn pretrim_json_strings_for_budget(val: &mut JsonValue, max_bytes: usize) -> bool {
    if val.to_json_string().len() <= max_bytes {
        return false;
    }
    let cap = (max_bytes / 4).clamp(48, 256);
    trim_long_fields_recursive(val, cap, 0)
}

fn trim_long_fields_recursive(val: &mut JsonValue, cap: usize, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    let mut trimmed = false;
    match val {
        JsonValue::Array(items) => {
            for item in items {
                if trim_long_fields_recursive(item, cap, depth + 1) {
                    trimmed = true;
                }
            }
        }
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                if matches!(k.as_str(), "rationale" | "context" | "summary" | "reason") {
                    if let JsonValue::Str(s) = v {
                        if s.len() > cap {
                            *s = cap_utf8_string(s, cap);
                            trimmed = true;
                        }
                    }
                } else if trim_long_fields_recursive(v, cap, depth + 1) {
                    trimmed = true;
                }
            }
        }
        _ => {}
    }
    trimmed
}

/// After compact truncation, prunes any dangling edges whose `source` or `target` node was
/// dropped from `nodes`, and synchronizes `node_count`, `edge_count`, and `count` fields.
pub fn sync_and_prune_truncated_json(val: &mut JsonValue) {
    let retained_nodes: Option<HashSet<String>> =
        val.get("nodes").and_then(JsonValue::as_array).map(|arr| {
            arr.iter()
                .filter_map(|n| n.get("canonical_id").and_then(JsonValue::as_str))
                .map(str::to_string)
                .collect()
        });

    if let Some(ref kept) = retained_nodes {
        if let Some(JsonValue::Array(edges)) = val.get_mut("edges") {
            edges.retain(|e| {
                let src_ok = e
                    .get("source")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|s| kept.contains(s));
                let tgt_ok = e
                    .get("target")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|t| kept.contains(t));
                src_ok && tgt_ok
            });
        }
    }

    let count_sync: Option<usize> = [
        "god_nodes",
        "surprises",
        "questions",
        "communities",
        "hyperedges",
        "matches",
    ]
    .iter()
    .find_map(|k| val.get(k).and_then(JsonValue::as_array).map(|a| a.len()));
    if let Some(len) = count_sync {
        if val.get("count").is_some() {
            val.set_key("count", JsonValue::Int(len as i64));
        }
    }
    if let Some(nodes_len) = val
        .get("nodes")
        .and_then(JsonValue::as_array)
        .map(|a| a.len())
    {
        if val.get("node_count").is_some() {
            val.set_key("node_count", JsonValue::Int(nodes_len as i64));
        }
    }
    if let Some(edges_len) = val
        .get("edges")
        .and_then(JsonValue::as_array)
        .map(|a| a.len())
    {
        if val.get("edge_count").is_some() {
            val.set_key("edge_count", JsonValue::Int(edges_len as i64));
        }
    }
}

/// Strictly extracts an optional non-negative integer (`u64`) parameter from MCP tool JSON.
///
/// - Missing or `null` returns `Ok(None)`.
/// - Negative integers, non-integer floats, strings, booleans, arrays, and objects return `Err`.
/// - Preserves JSON integers in `(i64::MAX, u64::MAX]` (such as `u64::MAX` parsed as `Float`
///   by `velum::json_parse`) so `MR1-12` extreme-bound clamping continues to work cleanly.
pub fn parse_mcp_opt_u64(args: &JsonValue, key: &str) -> Result<Option<u64>, String> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    match val {
        JsonValue::Null => Ok(None),
        JsonValue::Int(n) if *n >= 0 => Ok(Some(*n as u64)),
        JsonValue::Int(n) => Err(format!("'{key}' must be a non-negative integer, got {n}")),
        JsonValue::Float(f)
            if f.is_finite()
                && *f >= 9_223_372_036_854_775_808.0
                && *f <= 18_446_744_073_709_551_616.0
                && f.fract() == 0.0 =>
        {
            Ok(Some(u64::MAX))
        }
        other => Err(format!(
            "'{key}' must be a non-negative integer, got {other}"
        )),
    }
}

/// Strictly extracts a non-negative `u64` parameter from MCP tool JSON with a fallback default.
pub fn parse_mcp_u64(args: &JsonValue, key: &str, default: u64) -> Result<u64, String> {
    Ok(parse_mcp_opt_u64(args, key)?.unwrap_or(default))
}

/// Strictly extracts an optional non-negative `usize` parameter from MCP tool JSON.
pub fn parse_mcp_opt_usize(args: &JsonValue, key: &str) -> Result<Option<usize>, String> {
    Ok(parse_mcp_opt_u64(args, key)?.map(|v| usize::try_from(v).unwrap_or(usize::MAX)))
}

/// Strictly extracts a non-negative `usize` parameter from MCP tool JSON with a fallback default.
pub fn parse_mcp_usize(args: &JsonValue, key: &str, default: usize) -> Result<usize, String> {
    Ok(parse_mcp_opt_usize(args, key)?.unwrap_or(default))
}

/// Strictly parses an optional CLI flag value as a non-negative `u64` integer.
pub fn parse_cli_u64_flag(raw: Option<String>, flag: &str, default: u64) -> Result<u64, String> {
    let Some(val) = raw else {
        return Ok(default);
    };
    val.trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid value '{val}' for {flag}: expected a non-negative integer"))
}

/// Strictly parses an optional CLI flag value as a non-negative `usize` integer.
pub fn parse_cli_usize_flag(
    raw: Option<String>,
    flag: &str,
    default: usize,
) -> Result<usize, String> {
    let Some(val) = raw else {
        return Ok(default);
    };
    val.trim()
        .parse::<usize>()
        .map_err(|_| format!("invalid value '{val}' for {flag}: expected a non-negative integer"))
}

/// Strictly parses an optional CLI flag value as `Option<usize>`.
pub fn parse_cli_opt_usize_flag(raw: Option<String>, flag: &str) -> Result<Option<usize>, String> {
    let Some(val) = raw else {
        return Ok(None);
    };
    val.trim()
        .parse::<usize>()
        .map(Some)
        .map_err(|_| format!("invalid value '{val}' for {flag}: expected a non-negative integer"))
}

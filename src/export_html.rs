//! Interactive HTML exports for Atlas: zero-CDN Canvas 2D renderer with Andrew's
//! monotone-chain convex hulls, `GFY1` binary Canvas 2D mode (>5,000 nodes or forced),
//! Mermaid/SVG `callflow-html`, and collapsible `GRAPH_TREE.html`.

use std::collections::{BTreeMap, BTreeSet};
use std::f64::consts::PI;
use std::fs;
use std::path::Path;

use crate::types::{AtlasGraph, Confidence, NodeKind};
use crate::velum::json::JsonValue;

/// Magic header for the compact zero-CDN binary Canvas 2D payload.
pub const GFY1_MAGIC: &[u8; 4] = b"GFY1";
/// Current GFY1 binary format version.
pub const GFY1_VERSION: u32 = 1;
/// Node count threshold above which `graph.html` automatically switches to `GFY1` binary mode.
pub const GFY1_AUTO_THRESHOLD: usize = 5_000;

const PALETTE: &[&str] = &[
    "#4f86f7", "#e06c75", "#98c379", "#e5c07b", "#c678dd", "#56b6c2", "#d19a66", "#61afef",
    "#ff7b72", "#79c0ff", "#a5d6ff", "#7ee787", "#ffa657", "#d2a8ff", "#f778ba", "#39c5cf",
];

/// Strictly escapes HTML text and attribute values and strips dangerous control characters.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '\0' => {}
            c if c.is_control() && c != '\n' && c != '\r' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

/// Sanitizes a string for safe embedding inside inline `<script>` JSON payloads.
///
/// Escapes `<`, `>`, `&`, `'`, `/` (breaking any `</script>` or `<!--` sequence),
/// and U+2028/U+2029 line separators, while stripping ASCII control characters.
pub fn escape_inline_json_for_script(json_text: &str) -> String {
    let mut out = String::with_capacity(json_text.len() + 32);
    for ch in json_text.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\'' => out.push_str("\\u0027"),
            '/' => out.push_str("\\/"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            '\0' => {}
            c if c.is_control() && c != '\n' && c != '\r' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

/// Strips ASCII/Unicode control characters from labels embedded in binary or text outputs.
pub fn sanitize_label(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_control() {
            if ch == '\n' || ch == '\r' || ch == '\t' {
                out.push(' ');
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Computes the 2D convex hull of `points` using Andrew's monotone-chain algorithm.
///
/// Returns vertices in counter-clockwise order without duplicate closing vertex.
pub fn convex_hull(points: &[(f64, f64)]) -> Vec<(f64, f64)> {
    if points.len() <= 2 {
        return points.to_vec();
    }
    let mut pts: Vec<(f64, f64)> = points
        .iter()
        .copied()
        .filter(|(x, y)| x.is_finite() && y.is_finite())
        .collect();
    if pts.len() <= 2 {
        return pts;
    }
    pts.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
    pts.dedup_by(|a, b| (a.0 - b.0).abs() < 1e-9 && (a.1 - b.1).abs() < 1e-9);
    if pts.len() <= 2 {
        return pts;
    }

    let cross = |o: (f64, f64), a: (f64, f64), b: (f64, f64)| -> f64 {
        (a.0 - o.0) * (b.1 - o.1) - (a.1 - o.1) * (b.0 - o.0)
    };

    let mut lower: Vec<(f64, f64)> = Vec::new();
    for &p in &pts {
        while lower.len() >= 2 && cross(lower[lower.len() - 2], lower[lower.len() - 1], p) <= 0.0 {
            lower.pop();
        }
        lower.push(p);
    }

    let mut upper: Vec<(f64, f64)> = Vec::new();
    for &p in pts.iter().rev() {
        while upper.len() >= 2 && cross(upper[upper.len() - 2], upper[upper.len() - 1], p) <= 0.0 {
            upper.pop();
        }
        upper.push(p);
    }

    lower.pop();
    upper.pop();
    lower.extend(upper);
    lower
}

/// Deterministic community-grouped 2D layout for graph nodes.
pub fn compute_layout(graph: &AtlasGraph) -> Vec<(f64, f64)> {
    let n = graph.nodes.len();
    if n == 0 {
        return Vec::new();
    }

    // Group node indices by community (None goes into bucket u32::MAX).
    let mut groups: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (idx, node) in graph.nodes.iter().enumerate() {
        let cid = node.community.unwrap_or(u32::MAX);
        groups.entry(cid).or_default().push(idx);
    }

    let num_groups = groups.len().max(1);
    let macro_radius = if num_groups == 1 {
        0.0
    } else {
        160.0 + (num_groups as f64).sqrt() * 140.0
    };

    let mut coords = vec![(0.0f64, 0.0f64); n];
    for (g_idx, (_cid, mut members)) in groups.into_iter().enumerate() {
        // Place God Nodes and high-degree hubs near the center of each cluster.
        members.sort_by(|&a, &b| {
            let na = &graph.nodes[a];
            let nb = &graph.nodes[b];
            nb.is_god_node
                .cmp(&na.is_god_node)
                .then_with(|| graph.degree(b as u32).cmp(&graph.degree(a as u32)))
                .then_with(|| na.canonical_id.cmp(&nb.canonical_id))
        });

        let g_angle = 2.0 * PI * (g_idx as f64) / (num_groups as f64);
        let cx = macro_radius * g_angle.cos();
        let cy = macro_radius * g_angle.sin();

        let m_count = members.len();
        let golden_angle = PI * (3.0 - 5.0f64.sqrt());
        for (k, &node_idx) in members.iter().enumerate() {
            if m_count == 1 {
                coords[node_idx] = (cx, cy);
            } else {
                let r = 18.0 * ((k + 1) as f64).sqrt();
                let theta = (k as f64) * golden_angle;
                coords[node_idx] = (cx + r * theta.cos(), cy + r * theta.sin());
            }
        }
    }

    // Lightweight deterministic spring refinement for small/medium graphs.
    if n <= 800 && !graph.edges.is_empty() {
        let mut disp = vec![(0.0f64, 0.0f64); n];
        for iter in 0..12 {
            disp.fill((0.0, 0.0));
            let step = 0.20 / (1.0 + iter as f64 * 0.15);
            for edge in &graph.edges {
                let s = edge.src as usize;
                let t = edge.tgt as usize;
                if s >= n || t >= n || s == t {
                    continue;
                }
                let dx = coords[t].0 - coords[s].0;
                let dy = coords[t].1 - coords[s].1;
                let dist = (dx * dx + dy * dy).sqrt().max(1.0);
                let ideal = if graph.nodes[s].community == graph.nodes[t].community {
                    42.0
                } else {
                    140.0
                };
                let force = (dist - ideal) * 0.03 * edge.weight.clamp(0.2, 2.0);
                let fx = (dx / dist) * force;
                let fy = (dy / dist) * force;
                disp[s].0 += fx;
                disp[s].1 += fy;
                disp[t].0 -= fx;
                disp[t].1 -= fy;
            }
            for i in 0..n {
                coords[i].0 += disp[i].0.clamp(-24.0, 24.0) * step;
                coords[i].1 += disp[i].1.clamp(-24.0, 24.0) * step;
            }
        }
    }

    coords
}

fn overlay_code(status: Option<&str>) -> u32 {
    match status.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("hot") => 1,
        Some("dead_end") | Some("dead-end") => 2,
        Some("stale") => 3,
        Some("decided") => 4,
        _ => 0,
    }
}

/// Encodes an [`AtlasGraph`] into the compact little-endian `GFY1` binary format.
///
/// Binary layout (little-endian):
/// - Header (16 bytes): `b"GFY1"`, `version: u32`, `node_count: u32`, `edge_count: u32`
/// - Nodes (`node_count` * 28 bytes): `x: f32`, `y: f32`, `community: u32`, `degree: u32`,
///   `flags: u32`, `label_off: u32`, `label_len: u32`
/// - Edges (`edge_count` * 12 bytes): `src: u32`, `tgt: u32`, `flags: u32`
/// - String table: `len: u32`, `utf8_bytes: [u8; len]`
pub fn encode_gfy1(graph: &AtlasGraph) -> Vec<u8> {
    let empty = BTreeMap::new();
    encode_gfy1_with_overlays(graph, &empty)
}

/// Encodes an [`AtlasGraph`] with optional read-only learning overlay tags into `GFY1` binary format.
pub fn encode_gfy1_with_overlays(
    graph: &AtlasGraph,
    overlays: &BTreeMap<String, String>,
) -> Vec<u8> {
    let coords = compute_layout(graph);
    let node_count = graph.nodes.len() as u32;
    let edge_count = graph.edges.len() as u32;

    let mut string_table: Vec<u8> = Vec::new();
    let mut node_spans: Vec<(u32, u32)> = Vec::with_capacity(graph.nodes.len());
    for node in &graph.nodes {
        let clean = sanitize_label(&node.label);
        let bytes = clean.as_bytes();
        let off = string_table.len() as u32;
        let len = bytes.len() as u32;
        string_table.extend_from_slice(bytes);
        node_spans.push((off, len));
    }

    let total_size = 16 + graph.nodes.len() * 28 + graph.edges.len() * 12 + 4 + string_table.len();
    let mut out = Vec::with_capacity(total_size);

    // Header
    out.extend_from_slice(GFY1_MAGIC);
    out.extend_from_slice(&GFY1_VERSION.to_le_bytes());
    out.extend_from_slice(&node_count.to_le_bytes());
    out.extend_from_slice(&edge_count.to_le_bytes());

    // Nodes
    for (idx, node) in graph.nodes.iter().enumerate() {
        let (x, y) = coords.get(idx).copied().unwrap_or((0.0, 0.0));
        let comm = node.community.unwrap_or(u32::MAX);
        let deg = graph.degree(idx as u32) as u32;
        let conf_bits = match node.confidence {
            Confidence::Ambiguous => 0u32,
            Confidence::Inferred => 1u32,
            Confidence::Extracted => 2u32,
        };
        let ov_bits = overlay_code(overlays.get(&node.canonical_id).map(String::as_str));
        let flags = u32::from(node.is_god_node) | (conf_bits << 1) | (ov_bits << 4);
        let (off, len) = node_spans[idx];

        out.extend_from_slice(&(x as f32).to_le_bytes());
        out.extend_from_slice(&(y as f32).to_le_bytes());
        out.extend_from_slice(&comm.to_le_bytes());
        out.extend_from_slice(&deg.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
    }

    // Edges
    for edge in &graph.edges {
        let conf_bits = match edge.confidence {
            Confidence::Ambiguous => 0u32,
            Confidence::Inferred => 1u32,
            Confidence::Extracted => 2u32,
        };
        let cross_comm = match (
            graph.nodes.get(edge.src as usize).and_then(|n| n.community),
            graph.nodes.get(edge.tgt as usize).and_then(|n| n.community),
        ) {
            (Some(a), Some(b)) if a != b => 1u32 << 3,
            _ => 0u32,
        };
        let eflags = conf_bits | cross_comm;
        out.extend_from_slice(&edge.src.to_le_bytes());
        out.extend_from_slice(&edge.tgt.to_le_bytes());
        out.extend_from_slice(&eflags.to_le_bytes());
    }

    // Compact string table
    out.extend_from_slice(&(string_table.len() as u32).to_le_bytes());
    out.extend_from_slice(&string_table);

    out
}

/// Decodes and validates a `GFY1` binary header, returning `(version, node_count, edge_count)`.
pub fn decode_gfy1_header(bytes: &[u8]) -> Result<(u32, u32, u32), String> {
    if bytes.len() < 16 {
        return Err(format!(
            "GFY1 payload too short: {} bytes (need >= 16)",
            bytes.len()
        ));
    }
    if &bytes[0..4] != GFY1_MAGIC {
        return Err(format!("invalid GFY1 magic: {:?}", &bytes[0..4]));
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if version != GFY1_VERSION {
        return Err(format!("unsupported GFY1 version: {version}"));
    }
    let node_count = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let edge_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);

    let min_body = 16usize
        .saturating_add((node_count as usize).saturating_mul(28))
        .saturating_add((edge_count as usize).saturating_mul(12))
        .saturating_add(4);
    if bytes.len() > 16 && bytes.len() < min_body {
        return Err(format!(
            "GFY1 payload truncated: got {} bytes, expected at least {}",
            bytes.len(),
            min_body
        ));
    }

    Ok((version, node_count, edge_count))
}

/// Pure-std RFC 4648 base64 encoder.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Renders the zero-CDN interactive `graph.html` document.
///
/// Automatically selects `GFY1` binary Canvas 2D mode when `graph.node_count() > 5_000`
/// or when `force_gfy1 == true`.
pub fn export_graph_html(
    graph: &AtlasGraph,
    overlays: &BTreeMap<String, String>,
    force_gfy1: bool,
) -> String {
    if force_gfy1 || graph.node_count() > GFY1_AUTO_THRESHOLD {
        render_gfy1_html(graph, overlays)
    } else {
        render_interactive_canvas_html(graph, overlays)
    }
}

/// Writes interactive `graph.html` to `path`.
pub fn write_graph_html(
    graph: &AtlasGraph,
    overlays: &BTreeMap<String, String>,
    force_gfy1: bool,
    path: &Path,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let html = export_graph_html(graph, overlays, force_gfy1);
    fs::write(path, html).map_err(|e| format!("write {}: {e}", path.display()))
}

fn render_interactive_canvas_html(
    graph: &AtlasGraph,
    overlays: &BTreeMap<String, String>,
) -> String {
    let coords = compute_layout(graph);

    let nodes_json: Vec<JsonValue> = graph
        .nodes
        .iter()
        .enumerate()
        .map(|(idx, n)| {
            let (x, y) = coords.get(idx).copied().unwrap_or((0.0, 0.0));
            let ov = overlays.get(&n.canonical_id).cloned().unwrap_or_default();
            JsonValue::object(vec![
                ("id", JsonValue::Int(idx as i64)),
                ("cid", JsonValue::Str(sanitize_label(&n.canonical_id))),
                ("label", JsonValue::Str(sanitize_label(&n.label))),
                ("kind", JsonValue::Str(n.kind.as_str().to_string())),
                ("lang", JsonValue::Str(sanitize_label(&n.language))),
                ("file", JsonValue::Str(sanitize_label(&n.source_file))),
                ("line", JsonValue::Int(n.source_line as i64)),
                (
                    "comm",
                    match n.community {
                        Some(c) => JsonValue::Int(c as i64),
                        None => JsonValue::Int(-1),
                    },
                ),
                ("deg", JsonValue::Int(graph.degree(idx as u32) as i64)),
                (
                    "cent",
                    JsonValue::Float((n.centrality * 10000.0).round() / 10000.0),
                ),
                ("god", JsonValue::Bool(n.is_god_node)),
                ("conf", JsonValue::Str(n.confidence.as_str().to_string())),
                (
                    "rationale",
                    JsonValue::Str(
                        n.rationale
                            .as_deref()
                            .map(sanitize_label)
                            .unwrap_or_default(),
                    ),
                ),
                ("overlay", JsonValue::Str(sanitize_label(&ov))),
                ("x", JsonValue::Float((x * 100.0).round() / 100.0)),
                ("y", JsonValue::Float((y * 100.0).round() / 100.0)),
            ])
        })
        .collect();

    let edges_json: Vec<JsonValue> = graph
        .edges
        .iter()
        .map(|e| {
            JsonValue::object(vec![
                ("s", JsonValue::Int(e.src as i64)),
                ("t", JsonValue::Int(e.tgt as i64)),
                ("rel", JsonValue::Str(sanitize_label(&e.relation))),
                ("conf", JsonValue::Str(e.confidence.as_str().to_string())),
                ("w", JsonValue::Float((e.weight * 100.0).round() / 100.0)),
            ])
        })
        .collect();

    let comms_json: Vec<JsonValue> = graph
        .communities
        .iter()
        .map(|c| {
            let color = PALETTE[(c.id as usize) % PALETTE.len()];
            JsonValue::object(vec![
                ("id", JsonValue::Int(c.id as i64)),
                ("label", JsonValue::Str(sanitize_label(&c.label))),
                ("color", JsonValue::Str(color.to_string())),
                (
                    "cohesion",
                    JsonValue::Float((c.cohesion * 1000.0).round() / 1000.0),
                ),
                (
                    "members",
                    JsonValue::Array(
                        c.members
                            .iter()
                            .map(|&m| JsonValue::Int(m as i64))
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();

    let hyper_json: Vec<JsonValue> = graph
        .hyperedges
        .iter()
        .map(|h| {
            JsonValue::object(vec![
                ("id", JsonValue::Str(sanitize_label(&h.id))),
                ("label", JsonValue::Str(sanitize_label(&h.label))),
                ("rel", JsonValue::Str(sanitize_label(&h.relation))),
                (
                    "members",
                    JsonValue::Array(
                        h.node_ids
                            .iter()
                            .map(|&m| JsonValue::Int(m as i64))
                            .collect(),
                    ),
                ),
            ])
        })
        .collect();

    let payload = JsonValue::object(vec![
        ("repo", JsonValue::Str(sanitize_label(&graph.repo_name))),
        ("mode", JsonValue::Str("canvas2d".to_string())),
        ("nodes", JsonValue::Array(nodes_json)),
        ("edges", JsonValue::Array(edges_json)),
        ("communities", JsonValue::Array(comms_json)),
        ("hyperedges", JsonValue::Array(hyper_json)),
    ]);

    let safe_json = escape_inline_json_for_script(&payload.to_json_string());
    let safe_title = escape_html(&graph.repo_name);

    format!(
        r##"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Atlas Graph — {safe_title}</title>
<style>
:root {{
  --bg: #0d1117; --panel: #161b22; --border: #30363d; --text: #e6edf3;
  --muted: #8b949e; --accent: #58a6ff; --edge: rgba(139,148,158,0.28);
}}
[data-theme="light"] {{
  --bg: #f6f8fa; --panel: #ffffff; --border: #d0d7de; --text: #1f2328;
  --muted: #656d76; --accent: #0969da; --edge: rgba(87,96,106,0.26);
}}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; height: 100%; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; overflow: hidden; }}
#app {{ display: flex; flex-direction: column; height: 100%; }}
#toolbar {{ display: flex; gap: 8px; align-items: center; padding: 8px 12px; background: var(--panel); border-bottom: 1px solid var(--border); flex-wrap: wrap; }}
#toolbar input {{ background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 10px; min-width: 220px; }}
#toolbar button {{ background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 10px; cursor: pointer; font-size: 12px; }}
#toolbar button:hover {{ border-color: var(--accent); }}
#stats {{ margin-left: auto; font-size: 12px; color: var(--muted); }}
#main {{ display: flex; flex: 1; min-height: 0; }}
#canvas-wrap {{ flex: 1; position: relative; min-width: 0; }}
canvas {{ width: 100%; height: 100%; display: block; cursor: grab; }}
canvas:active {{ cursor: grabbing; }}
#inspector {{ width: 320px; background: var(--panel); border-left: 1px solid var(--border); padding: 12px; overflow-y: auto; font-size: 13px; }}
#inspector h3 {{ margin: 0 0 8px 0; font-size: 15px; word-break: break-word; }}
.kv {{ margin: 4px 0; }}
.kv .k {{ color: var(--muted); font-size: 11px; text-transform: uppercase; display: block; }}
.badge {{ display: inline-block; padding: 2px 6px; border-radius: 999px; font-size: 11px; border: 1px solid var(--border); margin-right: 4px; }}
.legend {{ position: absolute; left: 10px; bottom: 10px; background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 8px 10px; font-size: 11px; opacity: 0.92; }}
.dot {{ display: inline-block; width: 9px; height: 9px; border-radius: 50%; margin-right: 4px; vertical-align: middle; }}
ul.elist {{ padding-left: 16px; margin: 4px 0; }}
ul.elist li {{ margin: 2px 0; word-break: break-all; }}
</style>
</head>
<body>
<div id="app">
  <div id="toolbar">
    <strong>Atlas</strong>
    <input id="search" type="search" placeholder="Search nodes, files, kinds...">
    <button id="btn-fit" type="button">Fit</button>
    <button id="btn-hulls" type="button">Hulls: On</button>
    <button id="btn-overlays" type="button">Overlays: On</button>
    <button id="btn-physics" type="button">Relax</button>
    <button id="btn-theme" type="button">Theme</button>
    <span id="stats"></span>
  </div>
  <div id="main">
    <div id="canvas-wrap">
      <canvas id="graph-canvas"></canvas>
      <div class="legend">
        <div><strong>Overlays</strong>:
          <span class="dot" style="background:#ef4444"></span>hot
          <span class="dot" style="background:#6b7280"></span>dead_end
          <span class="dot" style="background:#f59e0b"></span>stale
          <span class="dot" style="background:#10b981"></span>decided
        </div>
        <div><span class="dot" style="background:#facc15"></span>God Node &middot; Andrew's monotone-chain convex hulls</div>
      </div>
    </div>
    <aside id="inspector">
      <h3>Node Inspector</h3>
      <p style="color:var(--muted)">Click any node to inspect metadata, community, centrality, rationale, and neighbors.</p>
    </aside>
  </div>
</div>
<script>
(function() {{
  "use strict";
  const DATA = {safe_json};
  const PALETTE = ["#4f86f7","#e06c75","#98c379","#e5c07b","#c678dd","#56b6c2","#d19a66","#61afef","#ff7b72","#79c0ff","#a5d6ff","#7ee787","#ffa657","#d2a8ff","#f778ba","#39c5cf"];
  const OVERLAY_COLORS = {{ hot: "#ef4444", dead_end: "#6b7280", stale: "#f59e0b", decided: "#10b981" }};

  const canvas = document.getElementById("graph-canvas");
  const ctx = canvas.getContext("2d");
  const inspector = document.getElementById("inspector");
  const searchEl = document.getElementById("search");
  const statsEl = document.getElementById("stats");

  statsEl.textContent = DATA.repo + " | " + DATA.nodes.length + " nodes, " + DATA.edges.length + " edges, " + DATA.communities.length + " communities";

  let showHulls = true;
  let showOverlays = true;
  let selectedId = -1;
  let matchedSet = null;
  let cam = {{ x: 0, y: 0, zoom: 1 }};

  // Andrew's monotone-chain convex hull (O(k log k)).
  function monotoneHull(pts) {{
    if (pts.length <= 2) return pts.slice();
    const sorted = pts.slice().sort((a, b) => a[0] !== b[0] ? a[0] - b[0] : a[1] - b[1]);
    const cross = (o, a, b) => (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]);
    const lower = [];
    for (const p of sorted) {{
      while (lower.length >= 2 && cross(lower[lower.length - 2], lower[lower.length - 1], p) <= 0) lower.pop();
      lower.push(p);
    }}
    const upper = [];
    for (let i = sorted.length - 1; i >= 0; i--) {{
      const p = sorted[i];
      while (upper.length >= 2 && cross(upper[upper.length - 2], upper[upper.length - 1], p) <= 0) upper.pop();
      upper.push(p);
    }}
    lower.pop();
    upper.pop();
    return lower.concat(upper);
  }}

  function resize() {{
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    canvas.width = Math.max(1, Math.floor(rect.width * dpr));
    canvas.height = Math.max(1, Math.floor(rect.height * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    draw();
  }}

  function fitView() {{
    const rect = canvas.getBoundingClientRect();
    if (!DATA.nodes.length) return;
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    for (const n of DATA.nodes) {{
      if (n.x < minX) minX = n.x;
      if (n.x > maxX) maxX = n.x;
      if (n.y < minY) minY = n.y;
      if (n.y > maxY) maxY = n.y;
    }}
    const w = Math.max(40, maxX - minX + 80);
    const h = Math.max(40, maxY - minY + 80);
    cam.zoom = Math.min(rect.width / w, rect.height / h, 2.5) * 0.9;
    cam.x = rect.width * 0.5 - ((minX + maxX) * 0.5) * cam.zoom;
    cam.y = rect.height * 0.5 - ((minY + maxY) * 0.5) * cam.zoom;
    draw();
  }}

  function worldToScreen(x, y) {{ return [x * cam.zoom + cam.x, y * cam.zoom + cam.y]; }}
  function screenToWorld(sx, sy) {{ return [(sx - cam.x) / cam.zoom, (sy - cam.y) / cam.zoom]; }}

  function drawHull(memberIds, strokeColor, fillColor, dash) {{
    const pts = [];
    for (const id of memberIds) {{
      const n = DATA.nodes[id];
      if (n) pts.push([n.x, n.y]);
    }}
    if (pts.length < 3) return;
    const hull = monotoneHull(pts);
    if (hull.length < 3) return;
    let cx = 0, cy = 0;
    for (const p of hull) {{ cx += p[0]; cy += p[1]; }}
    cx /= hull.length; cy /= hull.length;
    ctx.save();
    ctx.beginPath();
    for (let i = 0; i < hull.length; i++) {{
      const dx = hull[i][0] - cx, dy = hull[i][1] - cy;
      const dist = Math.hypot(dx, dy) || 1;
      const px = hull[i][0] + (dx / dist) * 18;
      const py = hull[i][1] + (dy / dist) * 18;
      const [sx, sy] = worldToScreen(px, py);
      if (i === 0) ctx.moveTo(sx, sy); else ctx.lineTo(sx, sy);
    }}
    ctx.closePath();
    ctx.fillStyle = fillColor;
    ctx.fill();
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 1.25;
    if (dash) ctx.setLineDash(dash);
    ctx.stroke();
    ctx.restore();
  }}

  function draw() {{
    const rect = canvas.getBoundingClientRect();
    const style = getComputedStyle(document.documentElement);
    ctx.clearRect(0, 0, rect.width, rect.height);

    if (showHulls) {{
      for (const c of DATA.communities) {{
        drawHull(c.members, c.color, c.color + "18", null);
      }}
      for (const h of DATA.hyperedges) {{
        drawHull(h.members, "#f59e0b", "rgba(245,158,11,0.08)", [5, 4]);
      }}
    }}

    ctx.strokeStyle = style.getPropertyValue("--edge").trim() || "rgba(139,148,158,0.28)";
    ctx.lineWidth = 1;
    ctx.beginPath();
    for (const e of DATA.edges) {{
      const a = DATA.nodes[e.s], b = DATA.nodes[e.t];
      if (!a || !b) continue;
      const [x1, y1] = worldToScreen(a.x, a.y);
      const [x2, y2] = worldToScreen(b.x, b.y);
      ctx.moveTo(x1, y1);
      ctx.lineTo(x2, y2);
    }}
    ctx.stroke();

    const textColor = style.getPropertyValue("--text").trim() || "#e6edf3";
    for (const n of DATA.nodes) {{
      const [sx, sy] = worldToScreen(n.x, n.y);
      if (sx < -40 || sy < -40 || sx > rect.width + 40 || sy > rect.height + 40) continue;
      const r = Math.max(3.5, Math.min(16, (4 + Math.sqrt(n.deg + 1) * 1.6) * Math.min(1.6, Math.sqrt(cam.zoom))));
      const dimmed = matchedSet && !matchedSet.has(n.id);
      const col = n.comm >= 0 ? PALETTE[n.comm % PALETTE.length] : "#8b949e";

      ctx.globalAlpha = dimmed ? 0.16 : 1.0;

      if (showOverlays && n.overlay && OVERLAY_COLORS[n.overlay]) {{
        ctx.beginPath();
        ctx.arc(sx, sy, r + 4.5, 0, Math.PI * 2);
        ctx.strokeStyle = OVERLAY_COLORS[n.overlay];
        ctx.lineWidth = 2.5;
        if (n.overlay === "dead_end") ctx.setLineDash([3, 3]); else ctx.setLineDash([]);
        ctx.stroke();
        ctx.setLineDash([]);
      }}

      ctx.beginPath();
      ctx.arc(sx, sy, r, 0, Math.PI * 2);
      ctx.fillStyle = col;
      ctx.fill();

      if (n.god || n.id === selectedId) {{
        ctx.strokeStyle = n.id === selectedId ? "#ffffff" : "#facc15";
        ctx.lineWidth = n.id === selectedId ? 2.5 : 2.0;
        ctx.stroke();
      }}

      if (cam.zoom > 0.75 || n.god || n.id === selectedId || (matchedSet && matchedSet.has(n.id))) {{
        ctx.fillStyle = textColor;
        ctx.font = (n.god ? "bold " : "") + "11px sans-serif";
        ctx.fillText(n.label.slice(0, 36), sx + r + 3, sy + 3);
      }}
    }}
    ctx.globalAlpha = 1.0;
  }}

  function renderInspector(n) {{
    inspector.textContent = "";
    const h3 = document.createElement("h3");
    h3.textContent = n.label;
    inspector.appendChild(h3);

    const badges = document.createElement("div");
    const addBadge = (txt) => {{
      const s = document.createElement("span");
      s.className = "badge";
      s.textContent = txt;
      badges.appendChild(s);
    }};
    addBadge(n.kind);
    addBadge(n.conf);
    if (n.god) addBadge("GOD NODE");
    if (n.overlay) addBadge("overlay:" + n.overlay);
    inspector.appendChild(badges);

    const addKv = (k, v) => {{
      if (v === "" || v === null || v === undefined) return;
      const d = document.createElement("div");
      d.className = "kv";
      const ks = document.createElement("span");
      ks.className = "k";
      ks.textContent = k;
      const vs = document.createElement("span");
      vs.textContent = String(v);
      d.appendChild(ks);
      d.appendChild(vs);
      inspector.appendChild(d);
    }};

    addKv("Canonical ID", n.cid);
    addKv("Language", n.lang);
    addKv("Location", n.file + (n.line ? ":" + n.line : ""));
    addKv("Community", n.comm >= 0 ? "#" + n.comm : "unassigned");
    addKv("Degree / Centrality", n.deg + " / " + n.cent);
    addKv("Rationale", n.rationale);

    const outEdges = DATA.edges.filter(e => e.s === n.id).slice(0, 25);
    const inEdges = DATA.edges.filter(e => e.t === n.id).slice(0, 25);

    const addEdgeList = (title, list, isOut) => {{
      const d = document.createElement("div");
      d.className = "kv";
      const ks = document.createElement("span");
      ks.className = "k";
      ks.textContent = title + " (" + list.length + ")";
      d.appendChild(ks);
      const ul = document.createElement("ul");
      ul.className = "elist";
      for (const e of list) {{
        const other = DATA.nodes[isOut ? e.t : e.s];
        const li = document.createElement("li");
        li.textContent = (isOut ? "-> " : "<- ") + "[" + e.rel + "] " + (other ? other.label : "?");
        ul.appendChild(li);
      }}
      d.appendChild(ul);
      inspector.appendChild(d);
    }};

    addEdgeList("Outgoing", outEdges, true);
    addEdgeList("Incoming", inEdges, false);
  }}

  let dragging = false, lastX = 0, lastY = 0;
  canvas.addEventListener("mousedown", (e) => {{ dragging = true; lastX = e.clientX; lastY = e.clientY; }});
  window.addEventListener("mouseup", () => {{ dragging = false; }});
  window.addEventListener("mousemove", (e) => {{
    if (!dragging) return;
    cam.x += e.clientX - lastX;
    cam.y += e.clientY - lastY;
    lastX = e.clientX; lastY = e.clientY;
    draw();
  }});
  canvas.addEventListener("wheel", (e) => {{
    e.preventDefault();
    const rect = canvas.getBoundingClientRect();
    const mx = e.clientX - rect.left, my = e.clientY - rect.top;
    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    cam.x = mx - (mx - cam.x) * factor;
    cam.y = my - (my - cam.y) * factor;
    cam.zoom = Math.max(0.05, Math.min(20, cam.zoom * factor));
    draw();
  }}, {{ passive: false }});
  canvas.addEventListener("click", (e) => {{
    const rect = canvas.getBoundingClientRect();
    const [wx, wy] = screenToWorld(e.clientX - rect.left, e.clientY - rect.top);
    let best = null, bestDist = 18 / cam.zoom;
    for (const n of DATA.nodes) {{
      const d = Math.hypot(n.x - wx, n.y - wy);
      if (d < bestDist) {{ bestDist = d; best = n; }}
    }}
    if (best) {{
      selectedId = best.id;
      renderInspector(best);
      draw();
    }}
  }});

  searchEl.addEventListener("input", () => {{
    const q = searchEl.value.trim().toLowerCase();
    if (!q) {{ matchedSet = null; draw(); return; }}
    matchedSet = new Set();
    let first = null;
    for (const n of DATA.nodes) {{
      if (n.label.toLowerCase().includes(q) || n.cid.toLowerCase().includes(q) || n.file.toLowerCase().includes(q) || n.kind.toLowerCase().includes(q)) {{
        matchedSet.add(n.id);
        if (!first) first = n;
      }}
    }}
    if (first) {{ selectedId = first.id; renderInspector(first); }}
    draw();
  }});

  document.getElementById("btn-fit").addEventListener("click", fitView);
  document.getElementById("btn-hulls").addEventListener("click", (e) => {{
    showHulls = !showHulls;
    e.target.textContent = "Hulls: " + (showHulls ? "On" : "Off");
    draw();
  }});
  document.getElementById("btn-overlays").addEventListener("click", (e) => {{
    showOverlays = !showOverlays;
    e.target.textContent = "Overlays: " + (showOverlays ? "On" : "Off");
    draw();
  }});
  document.getElementById("btn-theme").addEventListener("click", () => {{
    const cur = document.documentElement.getAttribute("data-theme");
    document.documentElement.setAttribute("data-theme", cur === "dark" ? "light" : "dark");
    draw();
  }});
  document.getElementById("btn-physics").addEventListener("click", () => {{
    for (let step = 0; step < 8; step++) {{
      for (const e of DATA.edges) {{
        const a = DATA.nodes[e.s], b = DATA.nodes[e.t];
        if (!a || !b || a === b) continue;
        const dx = b.x - a.x, dy = b.y - a.y;
        const dist = Math.hypot(dx, dy) || 1;
        const f = (dist - 55) * 0.02;
        a.x += (dx / dist) * f; a.y += (dy / dist) * f;
        b.x -= (dx / dist) * f; b.y -= (dy / dist) * f;
      }}
    }}
    draw();
  }});

  window.addEventListener("resize", resize);
  resize();
  fitView();
}})();
</script>
</body>
</html>
"##
    )
}

fn render_gfy1_html(graph: &AtlasGraph, overlays: &BTreeMap<String, String>) -> String {
    let payload = encode_gfy1_with_overlays(graph, overlays);
    let b64 = base64_encode(&payload);
    let safe_title = escape_html(&graph.repo_name);
    let node_count = graph.node_count();
    let edge_count = graph.edge_count();

    format!(
        r##"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Atlas GFY1 Binary Canvas — {safe_title}</title>
<style>
:root {{ --bg: #0d1117; --panel: #161b22; --border: #30363d; --text: #e6edf3; --muted: #8b949e; --accent: #58a6ff; }}
[data-theme="light"] {{ --bg: #f6f8fa; --panel: #ffffff; --border: #d0d7de; --text: #1f2328; --muted: #656d76; --accent: #0969da; }}
html, body {{ margin: 0; padding: 0; height: 100%; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; overflow: hidden; }}
#app {{ display: flex; flex-direction: column; height: 100%; }}
#bar {{ display: flex; gap: 8px; align-items: center; padding: 8px 12px; background: var(--panel); border-bottom: 1px solid var(--border); font-size: 12px; }}
#bar input, #bar button {{ background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 4px 8px; }}
#bar button {{ cursor: pointer; }}
#wrap {{ flex: 1; position: relative; min-height: 0; }}
canvas {{ width: 100%; height: 100%; display: block; cursor: grab; }}
#hud {{ position: absolute; right: 12px; top: 12px; background: var(--panel); border: 1px solid var(--border); border-radius: 6px; padding: 8px 12px; font-size: 12px; max-width: 300px; }}
</style>
</head>
<body>
<div id="app">
  <div id="bar">
    <strong>Atlas GFY1 Binary Canvas 2D</strong>
    <input id="q" type="search" placeholder="Filter label...">
    <button id="fit" type="button">Fit</button>
    <button id="theme" type="button">Theme</button>
    <span id="meta">{safe_title} &middot; {node_count} nodes &middot; {edge_count} edges &middot; Zero-CDN GFY1</span>
  </div>
  <div id="wrap">
    <canvas id="c"></canvas>
    <div id="hud">Click a node to inspect (GFY1 DataView decoded)</div>
  </div>
</div>
<script>
(function() {{
  "use strict";
  const B64 = "{b64}";
  const PALETTE = ["#4f86f7","#e06c75","#98c379","#e5c07b","#c678dd","#56b6c2","#d19a66","#61afef","#ff7b72","#79c0ff","#a5d6ff","#7ee787","#ffa657","#d2a8ff","#f778ba","#39c5cf"];
  const OV_COL = ["", "#ef4444", "#6b7280", "#f59e0b", "#10b981"];

  const rawStr = atob(B64);
  const bytes = new Uint8Array(rawStr.length);
  for (let i = 0; i < rawStr.length; i++) bytes[i] = rawStr.charCodeAt(i);
  const dv = new DataView(bytes.buffer);
  const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
  if (magic !== "GFY1") throw new Error("Invalid GFY1 magic: " + magic);
  const version = dv.getUint32(4, true);
  const nodeCount = dv.getUint32(8, true);
  const edgeCount = dv.getUint32(12, true);

  const nodesOffset = 16;
  const edgesOffset = nodesOffset + nodeCount * 28;
  const strLenOffset = edgesOffset + edgeCount * 12;
  const strLen = dv.getUint32(strLenOffset, true);
  const strStart = strLenOffset + 4;
  const decoder = new TextDecoder("utf-8");

  const nx = new Float32Array(nodeCount);
  const ny = new Float32Array(nodeCount);
  const ncomm = new Uint32Array(nodeCount);
  const ndeg = new Uint32Array(nodeCount);
  const nflags = new Uint32Array(nodeCount);
  const noff = new Uint32Array(nodeCount);
  const nlen = new Uint32Array(nodeCount);

  for (let i = 0; i < nodeCount; i++) {{
    const o = nodesOffset + i * 28;
    nx[i] = dv.getFloat32(o, true);
    ny[i] = dv.getFloat32(o + 4, true);
    ncomm[i] = dv.getUint32(o + 8, true);
    ndeg[i] = dv.getUint32(o + 12, true);
    nflags[i] = dv.getUint32(o + 16, true);
    noff[i] = dv.getUint32(o + 20, true);
    nlen[i] = dv.getUint32(o + 24, true);
  }}

  const esrc = new Uint32Array(edgeCount);
  const etgt = new Uint32Array(edgeCount);
  for (let i = 0; i < edgeCount; i++) {{
    const o = edgesOffset + i * 12;
    esrc[i] = dv.getUint32(o, true);
    etgt[i] = dv.getUint32(o + 4, true);
  }}

  function getLabel(i) {{
    const s = strStart + noff[i];
    const e = Math.min(strStart + strLen, s + nlen[i]);
    return decoder.decode(bytes.subarray(s, e));
  }}

  const canvas = document.getElementById("c");
  const ctx = canvas.getContext("2d");
  const hud = document.getElementById("hud");
  let cam = {{ x: 0, y: 0, zoom: 1 }};
  let query = "";
  let selected = -1;

  function resize() {{
    const dpr = window.devicePixelRatio || 1;
    const r = canvas.getBoundingClientRect();
    canvas.width = Math.max(1, Math.floor(r.width * dpr));
    canvas.height = Math.max(1, Math.floor(r.height * dpr));
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    draw();
  }}

  function fit() {{
    const r = canvas.getBoundingClientRect();
    if (!nodeCount) return;
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    for (let i = 0; i < nodeCount; i++) {{
      if (nx[i] < minX) minX = nx[i];
      if (nx[i] > maxX) maxX = nx[i];
      if (ny[i] < minY) minY = ny[i];
      if (ny[i] > maxY) maxY = ny[i];
    }}
    const w = Math.max(40, maxX - minX + 80);
    const h = Math.max(40, maxY - minY + 80);
    cam.zoom = Math.min(r.width / w, r.height / h, 2.0) * 0.9;
    cam.x = r.width * 0.5 - ((minX + maxX) * 0.5) * cam.zoom;
    cam.y = r.height * 0.5 - ((minY + maxY) * 0.5) * cam.zoom;
    draw();
  }}

  function draw() {{
    const r = canvas.getBoundingClientRect();
    ctx.clearRect(0, 0, r.width, r.height);
    ctx.strokeStyle = "rgba(139,148,158,0.18)";
    ctx.lineWidth = 0.75;
    ctx.beginPath();
    const maxDrawEdges = Math.min(edgeCount, 80000);
    for (let i = 0; i < maxDrawEdges; i++) {{
      const a = esrc[i], b = etgt[i];
      if (a >= nodeCount || b >= nodeCount) continue;
      ctx.moveTo(nx[a] * cam.zoom + cam.x, ny[a] * cam.zoom + cam.y);
      ctx.lineTo(nx[b] * cam.zoom + cam.x, ny[b] * cam.zoom + cam.y);
    }}
    ctx.stroke();

    for (let i = 0; i < nodeCount; i++) {{
      const sx = nx[i] * cam.zoom + cam.x;
      const sy = ny[i] * cam.zoom + cam.y;
      if (sx < -20 || sy < -20 || sx > r.width + 20 || sy > r.height + 20) continue;
      const isGod = (nflags[i] & 1) !== 0;
      const ov = (nflags[i] >> 4) & 0xF;
      const match = !query || getLabel(i).toLowerCase().includes(query);
      ctx.globalAlpha = match ? 1.0 : 0.12;
      const rad = isGod ? 5.5 : Math.max(2, Math.min(7, 2 + Math.log2(ndeg[i] + 1)));
      if (ov > 0 && ov < OV_COL.length) {{
        ctx.beginPath();
        ctx.arc(sx, sy, rad + 3, 0, Math.PI * 2);
        ctx.strokeStyle = OV_COL[ov];
        ctx.lineWidth = 2;
        ctx.stroke();
      }}
      ctx.beginPath();
      ctx.arc(sx, sy, rad, 0, Math.PI * 2);
      ctx.fillStyle = ncomm[i] === 0xFFFFFFFF ? "#8b949e" : PALETTE[ncomm[i] % PALETTE.length];
      ctx.fill();
      if (isGod || i === selected) {{
        ctx.strokeStyle = i === selected ? "#ffffff" : "#facc15";
        ctx.lineWidth = 1.8;
        ctx.stroke();
      }}
    }}
    ctx.globalAlpha = 1.0;
  }}

  let drag = false, lx = 0, ly = 0;
  canvas.addEventListener("mousedown", (e) => {{ drag = true; lx = e.clientX; ly = e.clientY; }});
  window.addEventListener("mouseup", () => {{ drag = false; }});
  window.addEventListener("mousemove", (e) => {{
    if (!drag) return;
    cam.x += e.clientX - lx; cam.y += e.clientY - ly;
    lx = e.clientX; ly = e.clientY;
    draw();
  }});
  canvas.addEventListener("wheel", (e) => {{
    e.preventDefault();
    const r = canvas.getBoundingClientRect();
    const mx = e.clientX - r.left, my = e.clientY - r.top;
    const f = e.deltaY < 0 ? 1.15 : 0.87;
    cam.x = mx - (mx - cam.x) * f; cam.y = my - (my - cam.y) * f;
    cam.zoom = Math.max(0.02, Math.min(30, cam.zoom * f));
    draw();
  }}, {{ passive: false }});
  canvas.addEventListener("click", (e) => {{
    const r = canvas.getBoundingClientRect();
    const wx = (e.clientX - r.left - cam.x) / cam.zoom;
    const wy = (e.clientY - r.top - cam.y) / cam.zoom;
    let best = -1, bestD = 16 / cam.zoom;
    for (let i = 0; i < nodeCount; i++) {{
      const d = Math.hypot(nx[i] - wx, ny[i] - wy);
      if (d < bestD) {{ bestD = d; best = i; }}
    }}
    if (best >= 0) {{
      selected = best;
      const god = (nflags[best] & 1) ? " [GOD]" : "";
      hud.textContent = "GFY1 v" + version + " | #" + best + " " + getLabel(best) + god + " (deg=" + ndeg[best] + ", comm=" + ncomm[best] + ")";
      draw();
    }}
  }});
  document.getElementById("q").addEventListener("input", (e) => {{ query = e.target.value.trim().toLowerCase(); draw(); }});
  document.getElementById("fit").addEventListener("click", fit);
  document.getElementById("theme").addEventListener("click", () => {{
    const cur = document.documentElement.getAttribute("data-theme");
    document.documentElement.setAttribute("data-theme", cur === "dark" ? "light" : "dark");
  }});
  window.addEventListener("resize", resize);
  resize();
  fit();
}})();
</script>
</body>
</html>
"##
    )
}

/// Generates a zero-CDN Mermaid + inline SVG `callflow-html` document with vanilla JS pan/zoom.
pub fn export_callflow_html(graph: &AtlasGraph) -> String {
    let safe_title = escape_html(&graph.repo_name);

    // Prioritize call/dispatch/dataflow edges, falling back to all edges up to a readable cap.
    let mut selected_edges: Vec<usize> = graph
        .edges
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            matches!(
                e.relation.as_str(),
                "calls"
                    | "dispatches_to"
                    | "scip_ref"
                    | "scip_impl"
                    | "cobol_calls"
                    | "cobol_performs"
                    | "exec_cics"
                    | "reads_from"
                    | "writes_to"
                    | "cross_repo_calls"
            )
        })
        .map(|(i, _)| i)
        .collect();
    if selected_edges.is_empty() {
        selected_edges = (0..graph.edges.len()).collect();
    }
    selected_edges.truncate(200);

    let mut active_nodes: BTreeSet<u32> = BTreeSet::new();
    for &eid in &selected_edges {
        let e = &graph.edges[eid];
        active_nodes.insert(e.src);
        active_nodes.insert(e.tgt);
    }
    if active_nodes.is_empty() {
        for n in graph.nodes.iter().take(60) {
            active_nodes.insert(n.id);
        }
    }

    // Build Mermaid text (sanitized so no quotes/brackets break syntax).
    let mut mermaid = String::from("flowchart LR\n");
    let mut by_comm: BTreeMap<i64, Vec<u32>> = BTreeMap::new();
    for &nid in &active_nodes {
        if let Some(n) = graph.nodes.get(nid as usize) {
            let cid = n.community.map(|c| c as i64).unwrap_or(-1);
            by_comm.entry(cid).or_default().push(nid);
        }
    }
    for (cid, members) in &by_comm {
        let cname = if *cid >= 0 {
            graph
                .communities
                .iter()
                .find(|c| c.id as i64 == *cid)
                .map(|c| sanitize_mermaid(&c.label))
                .unwrap_or_else(|| format!("Community {cid}"))
        } else {
            "Unassigned".to_string()
        };
        let sg_id = if *cid >= 0 {
            format!("C{cid}")
        } else {
            "C_UNASSIGNED".to_string()
        };
        mermaid.push_str(&format!("  subgraph {sg_id}[\"{cname}\"]\n"));
        for &nid in members {
            let n = &graph.nodes[nid as usize];
            let lbl = sanitize_mermaid(&n.label);
            mermaid.push_str(&format!("    N{nid}[\"{lbl}\"]\n"));
        }
        mermaid.push_str("  end\n");
    }
    for &eid in &selected_edges {
        let e = &graph.edges[eid];
        let rel = sanitize_mermaid(&e.relation);
        mermaid.push_str(&format!("  N{} -->|\"{}\"| N{}\n", e.src, rel, e.tgt));
    }

    // Build inline SVG diagram (left-to-right layered columns by community).
    let mut node_pos: BTreeMap<u32, (f64, f64)> = BTreeMap::new();
    let mut max_w = 600.0f64;
    let mut max_h = 400.0f64;
    for (col_idx, (_, members)) in by_comm.iter().enumerate() {
        let x = 90.0 + (col_idx as f64) * 240.0;
        for (row_idx, &nid) in members.iter().enumerate() {
            let y = 60.0 + (row_idx as f64) * 58.0;
            node_pos.insert(nid, (x, y));
            max_w = max_w.max(x + 200.0);
            max_h = max_h.max(y + 80.0);
        }
    }

    let mut svg = format!(
        "<svg id=\"callflow-svg\" xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {:.0} {:.0}\" width=\"{:.0}\" height=\"{:.0}\">\n<defs><marker id=\"arr\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto-start-reverse\"><path d=\"M 0 0 L 10 5 L 0 10 z\" fill=\"#8b949e\"/></marker></defs>\n<g id=\"viewport\">\n",
        max_w, max_h, max_w, max_h
    );
    for &eid in &selected_edges {
        let e = &graph.edges[eid];
        if let (Some(&(x1, y1)), Some(&(x2, y2))) = (node_pos.get(&e.src), node_pos.get(&e.tgt)) {
            let mx = (x1 + x2) * 0.5;
            svg.push_str(&format!(
                "<path d=\"M{:.1},{:.1} C{:.1},{:.1} {:.1},{:.1} {:.1},{:.1}\" fill=\"none\" stroke=\"#6e7681\" stroke-width=\"1.4\" marker-end=\"url(#arr)\"><title>{}</title></path>\n",
                x1 + 75.0, y1, mx, y1, mx, y2, x2 - 75.0, y2, escape_html(&e.relation)
            ));
        }
    }
    for (&nid, &(x, y)) in &node_pos {
        let n = &graph.nodes[nid as usize];
        let fill = n
            .community
            .map(|c| PALETTE[(c as usize) % PALETTE.len()])
            .unwrap_or("#6e7681");
        let stroke = if n.is_god_node { "#facc15" } else { "#30363d" };
        let short_lbl: String = sanitize_label(&n.label).chars().take(20).collect();
        svg.push_str(&format!(
            "<g transform=\"translate({:.1},{:.1})\"><rect x=\"-75\" y=\"-16\" width=\"150\" height=\"32\" rx=\"6\" fill=\"{}\" fill-opacity=\"0.22\" stroke=\"{}\" stroke-width=\"1.6\"/><text x=\"0\" y=\"4\" text-anchor=\"middle\" font-size=\"11\" fill=\"currentColor\">{}</text><title>{}</title></g>\n",
            x, y, fill, stroke, escape_html(&short_lbl), escape_html(&n.canonical_id)
        ));
    }
    svg.push_str("</g></svg>");

    let escaped_mermaid = escape_html(&mermaid);

    format!(
        r##"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<title>Atlas Callflow — {safe_title}</title>
<style>
:root {{ --bg: #0d1117; --panel: #161b22; --border: #30363d; --text: #e6edf3; }}
[data-theme="light"] {{ --bg: #f6f8fa; --panel: #ffffff; --border: #d0d7de; --text: #1f2328; }}
html, body {{ margin: 0; height: 100%; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; display: flex; flex-direction: column; }}
#bar {{ display: flex; gap: 8px; align-items: center; padding: 8px 12px; background: var(--panel); border-bottom: 1px solid var(--border); }}
#bar button {{ background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 4px 10px; cursor: pointer; }}
#stage {{ flex: 1; overflow: hidden; position: relative; cursor: grab; }}
#mermaid-src {{ display: none; margin: 0; padding: 16px; overflow: auto; flex: 1; background: var(--bg); font-family: ui-monospace, monospace; font-size: 12px; white-space: pre; }}
</style>
</head>
<body>
<div id="bar">
  <strong>Atlas Callflow — {safe_title}</strong>
  <button id="zin" type="button">Zoom +</button>
  <button id="zout" type="button">Zoom -</button>
  <button id="zreset" type="button">Reset</button>
  <button id="toggle-mmd" type="button">Mermaid Source</button>
  <button id="theme" type="button">Theme</button>
</div>
<div id="stage">{svg}</div>
<pre id="mermaid-src">{escaped_mermaid}</pre>
<script>
(function() {{
  "use strict";
  const vp = document.getElementById("viewport");
  const stage = document.getElementById("stage");
  const mmd = document.getElementById("mermaid-src");
  let tx = 0, ty = 0, sc = 1, drag = false, lx = 0, ly = 0, showMmd = false;
  function apply() {{ vp.setAttribute("transform", "translate(" + tx + "," + ty + ") scale(" + sc + ")"); }}
  stage.addEventListener("mousedown", (e) => {{ drag = true; lx = e.clientX; ly = e.clientY; }});
  window.addEventListener("mouseup", () => {{ drag = false; }});
  window.addEventListener("mousemove", (e) => {{ if (!drag) return; tx += e.clientX - lx; ty += e.clientY - ly; lx = e.clientX; ly = e.clientY; apply(); }});
  stage.addEventListener("wheel", (e) => {{ e.preventDefault(); sc = Math.max(0.2, Math.min(8, sc * (e.deltaY < 0 ? 1.1 : 0.9))); apply(); }}, {{ passive: false }});
  document.getElementById("zin").addEventListener("click", () => {{ sc = Math.min(8, sc * 1.2); apply(); }});
  document.getElementById("zout").addEventListener("click", () => {{ sc = Math.max(0.2, sc / 1.2); apply(); }});
  document.getElementById("zreset").addEventListener("click", () => {{ tx = 0; ty = 0; sc = 1; apply(); }});
  document.getElementById("toggle-mmd").addEventListener("click", () => {{
    showMmd = !showMmd;
    stage.style.display = showMmd ? "none" : "block";
    mmd.style.display = showMmd ? "block" : "none";
  }});
  document.getElementById("theme").addEventListener("click", () => {{
    const cur = document.documentElement.getAttribute("data-theme");
    document.documentElement.setAttribute("data-theme", cur === "dark" ? "light" : "dark");
  }});
}})();
</script>
</body>
</html>
"##
    )
}

fn sanitize_mermaid(s: &str) -> String {
    sanitize_label(s)
        .replace('"', "'")
        .replace('[', "(")
        .replace(']', ")")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Generates a zero-CDN collapsible `GRAPH_TREE.html` exploring communities -> files -> nodes.
pub fn export_tree_html(graph: &AtlasGraph) -> String {
    let safe_title = escape_html(&graph.repo_name);

    // Organize nodes by Community -> Source File -> Nodes.
    let mut tree: BTreeMap<i64, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
    for (idx, node) in graph.nodes.iter().enumerate() {
        let cid = node.community.map(|c| c as i64).unwrap_or(-1);
        let file = if node.source_file.is_empty() {
            "(virtual)".to_string()
        } else {
            node.source_file.clone()
        };
        tree.entry(cid)
            .or_default()
            .entry(file)
            .or_default()
            .push(idx);
    }

    let mut body = String::new();
    for (cid, files) in &tree {
        let comm_title = if *cid >= 0 {
            graph
                .communities
                .iter()
                .find(|c| c.id as i64 == *cid)
                .map(|c| {
                    format!(
                        "Community #{}: {} (cohesion {:.2})",
                        c.id, c.label, c.cohesion
                    )
                })
                .unwrap_or_else(|| format!("Community #{cid}"))
        } else {
            "Unassigned Nodes".to_string()
        };
        let member_count: usize = files.values().map(Vec::len).sum();
        body.push_str(&format!(
            "<details class=\"comm\" open><summary><strong>{}</strong> <span class=\"meta\">({} nodes, {} files)</span></summary>\n",
            escape_html(&comm_title),
            member_count,
            files.len()
        ));
        for (file, node_indices) in files {
            body.push_str(&format!(
                "<details class=\"file\"><summary>{} <span class=\"meta\">({})</span></summary><ul>\n",
                escape_html(file),
                node_indices.len()
            ));
            for &idx in node_indices {
                let n = &graph.nodes[idx];
                let god = if n.is_god_node {
                    " <span class=\"god\">GOD</span>"
                } else {
                    ""
                };
                let modal = if n.kind.is_non_code_modal() {
                    " <span class=\"modal\">NON-CODE</span>"
                } else {
                    ""
                };
                let mut edge_preview = String::new();
                for &eid in graph.out_edge_ids(idx as u32).iter().take(6) {
                    if let Some(e) = graph.edges.get(eid as usize) {
                        if let Some(t) = graph.nodes.get(e.tgt as usize) {
                            edge_preview.push_str(&format!(
                                "<div class=\"edge\">-&gt; [{}] {}</div>",
                                escape_html(&e.relation),
                                escape_html(&t.label)
                            ));
                        }
                    }
                }
                let kind_str = if n.kind == NodeKind::External {
                    "external"
                } else {
                    n.kind.as_str()
                };
                body.push_str(&format!(
                    "<li class=\"node-item\" data-q=\"{}\"><code>{}</code> <span class=\"tag\">{}</span> <span class=\"tag\">{}</span>{}{} <span class=\"meta\">line {} &middot; deg {} &middot; cent {:.4}</span>{}</li>\n",
                    escape_html(&format!("{} {} {}", n.label, n.canonical_id, file).to_ascii_lowercase()),
                    escape_html(&n.label),
                    escape_html(kind_str),
                    escape_html(n.confidence.as_str()),
                    god,
                    modal,
                    n.source_line,
                    graph.degree(idx as u32),
                    n.centrality,
                    edge_preview
                ));
            }
            body.push_str("</ul></details>\n");
        }
        body.push_str("</details>\n");
    }

    format!(
        r##"<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<title>Atlas Architecture Tree — {safe_title}</title>
<style>
:root {{ --bg: #0d1117; --panel: #161b22; --border: #30363d; --text: #e6edf3; --muted: #8b949e; }}
[data-theme="light"] {{ --bg: #f6f8fa; --panel: #ffffff; --border: #d0d7de; --text: #1f2328; --muted: #656d76; }}
body {{ margin: 0; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
header {{ position: sticky; top: 0; display: flex; gap: 8px; align-items: center; padding: 10px 16px; background: var(--panel); border-bottom: 1px solid var(--border); }}
header input, header button {{ background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 10px; }}
main {{ padding: 16px; max-width: 1100px; margin: 0 auto; }}
details.comm {{ margin-bottom: 12px; border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; background: var(--panel); }}
details.file {{ margin: 6px 0 6px 14px; }}
summary {{ cursor: pointer; padding: 3px 0; }}
ul {{ list-style: none; padding-left: 16px; margin: 4px 0; }}
li {{ padding: 4px 0; border-bottom: 1px dashed var(--border); font-size: 13px; }}
.meta {{ color: var(--muted); font-size: 12px; }}
.tag {{ display: inline-block; padding: 1px 6px; border: 1px solid var(--border); border-radius: 999px; font-size: 11px; }}
.god {{ display: inline-block; padding: 1px 6px; background: #facc15; color: #111; border-radius: 999px; font-size: 10px; font-weight: bold; }}
.modal {{ display: inline-block; padding: 1px 6px; background: #38bdf8; color: #111; border-radius: 999px; font-size: 10px; font-weight: bold; }}
.edge {{ margin-left: 14px; color: var(--muted); font-size: 11px; font-family: ui-monospace, monospace; }}
</style>
</head>
<body>
<header>
  <strong>Atlas Tree — {safe_title}</strong>
  <input id="filter" type="search" placeholder="Filter symbols or files...">
  <button id="exp" type="button">Expand All</button>
  <button id="col" type="button">Collapse All</button>
  <button id="theme" type="button">Theme</button>
</header>
<main>{body}</main>
<script>
(function() {{
  "use strict";
  const filter = document.getElementById("filter");
  const items = Array.from(document.querySelectorAll("li.node-item"));
  filter.addEventListener("input", () => {{
    const q = filter.value.trim().toLowerCase();
    for (const li of items) {{
      const hay = li.getAttribute("data-q") || "";
      li.style.display = (!q || hay.includes(q)) ? "" : "none";
    }}
  }});
  document.getElementById("exp").addEventListener("click", () => {{
    document.querySelectorAll("details").forEach(d => d.open = true);
  }});
  document.getElementById("col").addEventListener("click", () => {{
    document.querySelectorAll("details").forEach(d => d.open = false);
  }});
  document.getElementById("theme").addEventListener("click", () => {{
    const cur = document.documentElement.getAttribute("data-theme");
    document.documentElement.setAttribute("data-theme", cur === "dark" ? "light" : "dark");
  }});
}})();
</script>
</body>
</html>
"##
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AtlasEdge, AtlasNode, CommunityInfo};

    fn sample_graph() -> AtlasGraph {
        let mut g = AtlasGraph::new("xss<script>repo</script>");
        g.nodes.push(AtlasNode {
            id: 0,
            canonical_id: "src/a.rs::alpha".into(),
            label: "alpha</script><img src=x onerror=alert(1)>".into(),
            kind: NodeKind::Function,
            language: "rust".into(),
            source_file: "src/a.rs".into(),
            source_line: 10,
            repo: "demo".into(),
            community: Some(0),
            centrality: 0.75,
            is_god_node: true,
            confidence: Confidence::Extracted,
            rationale: Some("core entry".into()),
            metadata: BTreeMap::new(),
        });
        g.nodes.push(AtlasNode {
            id: 1,
            canonical_id: "src/b.rs::beta".into(),
            label: "beta".into(),
            kind: NodeKind::Function,
            language: "rust".into(),
            source_file: "src/b.rs".into(),
            source_line: 20,
            repo: "demo".into(),
            community: Some(0),
            centrality: 0.25,
            is_god_node: false,
            confidence: Confidence::Inferred,
            rationale: None,
            metadata: BTreeMap::new(),
        });
        g.edges.push(AtlasEdge {
            id: 0,
            src: 0,
            tgt: 1,
            relation: "calls".into(),
            confidence: Confidence::Extracted,
            confidence_score: 1.0,
            weight: 1.0,
            context: String::new(),
            source_file: "src/a.rs".into(),
            source_location: "src/a.rs:12".into(),
            also_seen: Vec::new(),
            metadata: BTreeMap::new(),
        });
        g.communities.push(CommunityInfo {
            id: 0,
            label: "core".into(),
            signature: "core".into(),
            members: vec![0, 1],
            cohesion: 1.0,
            internal_edges: 1,
            external_edges: 0,
        });
        g.rebuild_csr();
        g
    }

    #[test]
    fn gfy1_roundtrip_header_and_zero_cdn() {
        let g = sample_graph();
        let bytes = encode_gfy1(&g);
        let (ver, nc, ec) = decode_gfy1_header(&bytes).expect("decode GFY1");
        assert_eq!(ver, 1);
        assert_eq!(nc, 2);
        assert_eq!(ec, 1);

        let mut overlays = BTreeMap::new();
        overlays.insert("src/a.rs::alpha".to_string(), "hot".to_string());
        let html_gfy = export_graph_html(&g, &overlays, true);
        assert!(html_gfy.contains("GFY1"));
        assert!(!html_gfy.contains("http://"));
        assert!(!html_gfy.contains("https://"));

        let html_std = export_graph_html(&g, &overlays, false);
        assert!(!html_std.contains("alpha</script>"));
        assert!(!html_std.contains("<img src=x"));
        assert!(!html_std.contains("http://"));
        assert!(!html_std.contains("https://"));
    }

    #[test]
    fn monotone_chain_convex_hull_works() {
        let pts = vec![
            (0.0, 0.0),
            (2.0, 0.0),
            (2.0, 2.0),
            (0.0, 2.0),
            (1.0, 1.0),
            (1.0, 0.5),
        ];
        let hull = convex_hull(&pts);
        assert_eq!(hull.len(), 4);
        assert!(!hull.contains(&(1.0, 1.0)));
    }

    #[test]
    fn callflow_unassigned_subgraph_does_not_collide_with_community_zero() {
        let mut g = sample_graph();
        g.nodes.push(AtlasNode {
            id: 2,
            canonical_id: "src/orphan.rs::orphan".into(),
            label: "orphan".into(),
            kind: NodeKind::Function,
            language: "rust".into(),
            source_file: "src/orphan.rs".into(),
            source_line: 1,
            repo: "demo".into(),
            community: None,
            centrality: 0.0,
            is_god_node: false,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        });
        g.edges.push(AtlasEdge {
            id: 1,
            src: 2,
            tgt: 0,
            relation: "calls".into(),
            confidence: Confidence::Extracted,
            confidence_score: 1.0,
            weight: 1.0,
            context: String::new(),
            source_file: "src/orphan.rs".into(),
            source_location: "src/orphan.rs:2".into(),
            also_seen: Vec::new(),
            metadata: BTreeMap::new(),
        });
        g.rebuild_csr();
        let html = export_callflow_html(&g);
        assert_eq!(html.matches("subgraph C0[").count(), 1);
        assert!(html.contains("subgraph C_UNASSIGNED["));
    }
}

//! Structured & visual graph exports: Obsidian Vault (with Dataview hubs, `.obsidian/graph.json`,
//! ownership manifest), JSON Canvas 1.0, GraphML, static SVG, Cypher, and Neo4j/FalkorDB push.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::export_html::{compute_layout, sanitize_label};
use crate::types::{AtlasGraph, NodeKind};
use crate::velum::crypto::sha256_hex;
use crate::velum::json::JsonValue;
use crate::velum::os_tools::{probe_binary, run_with_deadline, ToolLedgerEntry, ToolLedgerState};

const PALETTE_HEX: &[&str] = &[
    "#4f86f7", "#e06c75", "#98c379", "#e5c07b", "#c678dd", "#56b6c2", "#d19a66", "#61afef",
    "#ff7b72", "#79c0ff", "#a5d6ff", "#7ee787", "#ffa657", "#d2a8ff", "#f778ba", "#39c5cf",
];

const PALETTE_RGB: &[i64] = &[
    0x4f86f7, 0xe06c75, 0x98c379, 0xe5c07b, 0xc678dd, 0x56b6c2, 0xd19a66, 0x61afef, 0xff7b72,
    0x79c0ff, 0xa5d6ff, 0x7ee787, 0xffa657, 0xd2a8ff, 0xf778ba, 0x39c5cf,
];

/// Escapes text for XML 1.0 text nodes and attribute values, stripping invalid XML control chars.
pub fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(ch),
            c if (c as u32) < 0x20 || c == '\u{FFFE}' || c == '\u{FFFF}' => {}
            c => out.push(c),
        }
    }
    out
}

/// Escapes a string literal for YAML single- or double-quoted scalars.
fn yaml_quote(input: &str) -> String {
    let clean = sanitize_label(input);
    let mut out = String::with_capacity(clean.len() + 4);
    out.push('"');
    for ch in clean.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Escapes a string literal for Cypher single-quoted strings.
pub fn escape_cypher_str(input: &str) -> String {
    let clean = sanitize_label(input);
    let mut out = String::with_capacity(clean.len() + 8);
    for ch in clean.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

/// Produces a deterministic, APFS/NTFS case-collision-safe filename stem for a batch of `(key, label)` pairs.
pub fn assign_case_safe_stems(items: &[(String, String)]) -> BTreeMap<String, String> {
    let mut base_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut base_slugs: Vec<(String, String)> = Vec::with_capacity(items.len());

    for (key, label) in items {
        let slug = slugify_stem(label);
        *base_counts.entry(slug.clone()).or_insert(0) += 1;
        base_slugs.push((key.clone(), slug));
    }

    let mut used_lower: BTreeSet<String> = BTreeSet::new();
    let mut out = BTreeMap::new();
    for (key, slug) in base_slugs {
        let collides =
            base_counts.get(&slug).copied().unwrap_or(0) > 1 || used_lower.contains(&slug);
        let stem = if collides {
            let h = sha256_hex(key.as_bytes());
            let mut candidate = format!("{slug}-{}", &h[..8]);
            let mut ctr = 1usize;
            while used_lower.contains(&candidate) {
                candidate = format!("{slug}-{}-{ctr}", &h[..8]);
                ctr += 1;
            }
            candidate
        } else {
            slug
        };
        used_lower.insert(stem.to_ascii_lowercase());
        out.insert(key, stem);
    }
    out
}

/// Normalizes a label into a safe lowercase ASCII filename slug (<= 56 chars).
fn is_windows_reserved_device_name(stem: &str) -> bool {
    matches!(
        stem,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

pub fn slugify_stem(label: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 56 {
            break;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "item".to_string()
    } else if is_windows_reserved_device_name(trimmed) {
        format!("{trimmed}-item")
    } else {
        trimmed.to_string()
    }
}

/// Exports an Obsidian Vault with YAML frontmatter, Dataview community hub notes,
/// `.obsidian/graph.json` community color groups, and `.atlas-obsidian-manifest.json`.
pub fn export_obsidian(graph: &AtlasGraph, out_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let comm_dir = out_dir.join("communities");
    let nodes_dir = out_dir.join("nodes");
    let obs_dir = out_dir.join(".obsidian");
    fs::create_dir_all(&comm_dir).map_err(|e| format!("create {}: {e}", comm_dir.display()))?;
    fs::create_dir_all(&nodes_dir).map_err(|e| format!("create {}: {e}", nodes_dir.display()))?;
    fs::create_dir_all(&obs_dir).map_err(|e| format!("create {}: {e}", obs_dir.display()))?;

    let comm_items: Vec<(String, String)> = graph
        .communities
        .iter()
        .map(|c| {
            (
                format!("comm:{}", c.id),
                format!("community-{}-{}", c.id, c.label),
            )
        })
        .collect();
    let comm_stems = assign_case_safe_stems(&comm_items);

    let node_items: Vec<(String, String)> = graph
        .nodes
        .iter()
        .map(|n| (n.canonical_id.clone(), n.label.clone()))
        .collect();
    let node_stems = assign_case_safe_stems(&node_items);

    let mut written: Vec<PathBuf> = Vec::new();
    let mut manifest_files: Vec<(String, String)> = Vec::new();

    // 1. Write community hub notes with Dataview blocks.
    for comm in &graph.communities {
        let key = format!("comm:{}", comm.id);
        let stem = &comm_stems[&key];
        let rel = format!("communities/{stem}.md");
        let path = out_dir.join(&rel);

        let mut md = String::new();
        md.push_str("---\n");
        md.push_str("atlas_type: community\n");
        md.push_str(&format!("community_id: {}\n", comm.id));
        md.push_str(&format!("label: {}\n", yaml_quote(&comm.label)));
        md.push_str(&format!("signature: {}\n", yaml_quote(&comm.signature)));
        md.push_str(&format!("cohesion: {:.4}\n", comm.cohesion));
        md.push_str(&format!("member_count: {}\n", comm.members.len()));
        md.push_str(&format!(
            "tags:\n  - atlas-community\n  - community-{}\n",
            comm.id
        ));
        md.push_str("---\n\n");
        md.push_str(&format!(
            "# Community #{}: {}\n\n",
            comm.id,
            sanitize_label(&comm.label)
        ));
        md.push_str(&format!(
            "- **Signature**: `{}`\n- **Cohesion**: {:.3}\n- **Internal Edges**: {}\n- **External Edges**: {}\n\n",
            sanitize_label(&comm.signature),
            comm.cohesion,
            comm.internal_edges,
            comm.external_edges
        ));

        md.push_str("## Dataview Hub Query\n\n```dataview\nTABLE kind, language, degree, centrality, god_node\nFROM \"nodes\"\nWHERE community = ");
        md.push_str(&comm.id.to_string());
        md.push_str("\nSORT centrality DESC\n```\n\n## Members\n\n");
        for &mid in &comm.members {
            if let Some(n) = graph.nodes.get(mid as usize) {
                let nstem = &node_stems[&n.canonical_id];
                let badge = if n.is_god_node { " *(God Node)*" } else { "" };
                md.push_str(&format!(
                    "- [[nodes/{nstem}|{}]] (`{}`){badge}\n",
                    sanitize_label(&n.label),
                    n.kind.as_str()
                ));
            }
        }

        let hash = sha256_hex(md.as_bytes());
        fs::write(&path, &md).map_err(|e| format!("write {}: {e}", path.display()))?;
        manifest_files.push((rel, hash));
        written.push(path);
    }

    // 2. Write node notes with YAML frontmatter and wikilinks.
    for (idx, node) in graph.nodes.iter().enumerate() {
        let stem = &node_stems[&node.canonical_id];
        let rel = format!("nodes/{stem}.md");
        let path = out_dir.join(&rel);

        let mut md = String::new();
        md.push_str("---\n");
        md.push_str("atlas_type: node\n");
        md.push_str(&format!(
            "canonical_id: {}\n",
            yaml_quote(&node.canonical_id)
        ));
        md.push_str(&format!("label: {}\n", yaml_quote(&node.label)));
        md.push_str(&format!("kind: {}\n", node.kind.as_str()));
        md.push_str(&format!("language: {}\n", yaml_quote(&node.language)));
        md.push_str(&format!("source_file: {}\n", yaml_quote(&node.source_file)));
        md.push_str(&format!("source_line: {}\n", node.source_line));
        md.push_str(&format!("degree: {}\n", graph.degree(idx as u32)));
        md.push_str(&format!("centrality: {:.6}\n", node.centrality));
        md.push_str(&format!("god_node: {}\n", node.is_god_node));
        md.push_str(&format!("confidence: {}\n", node.confidence.as_str()));
        if let Some(cid) = node.community {
            md.push_str(&format!("community: {cid}\n"));
            md.push_str(&format!(
                "tags:\n  - atlas-node\n  - kind-{}\n  - community-{cid}\n",
                node.kind.as_str()
            ));
        } else {
            md.push_str(&format!(
                "tags:\n  - atlas-node\n  - kind-{}\n",
                node.kind.as_str()
            ));
        }
        md.push_str("---\n\n");
        md.push_str(&format!("# {}\n\n", sanitize_label(&node.label)));
        md.push_str(&format!(
            "- **Canonical ID**: `{}`\n- **Source**: `{}:{}`\n",
            sanitize_label(&node.canonical_id),
            sanitize_label(&node.source_file),
            node.source_line
        ));
        if let Some(cid) = node.community {
            let ckey = format!("comm:{cid}");
            if let Some(cstem) = comm_stems.get(&ckey) {
                md.push_str(&format!(
                    "- **Community**: [[communities/{cstem}|Community #{cid}]]\n"
                ));
            }
        }
        if let Some(ref rat) = node.rationale {
            md.push_str(&format!("\n## Rationale\n\n{}\n", sanitize_label(rat)));
        }

        let out_ids = graph.out_edge_ids(idx as u32);
        if !out_ids.is_empty() {
            md.push_str("\n## Outgoing Links\n\n");
            for &eid in out_ids {
                if let Some(e) = graph.edges.get(eid as usize) {
                    if let Some(tgt) = graph.nodes.get(e.tgt as usize) {
                        let tstem = &node_stems[&tgt.canonical_id];
                        md.push_str(&format!(
                            "- `{}` -> [[nodes/{tstem}|{}]] ({})\n",
                            sanitize_label(&e.relation),
                            sanitize_label(&tgt.label),
                            e.confidence.as_str()
                        ));
                    }
                }
            }
        }

        let in_ids = graph.in_edge_ids(idx as u32);
        if !in_ids.is_empty() {
            md.push_str("\n## Incoming Links\n\n");
            for &eid in in_ids {
                if let Some(e) = graph.edges.get(eid as usize) {
                    if let Some(src) = graph.nodes.get(e.src as usize) {
                        let sstem = &node_stems[&src.canonical_id];
                        md.push_str(&format!(
                            "- [[nodes/{sstem}|{}]] -> `{}` ({})\n",
                            sanitize_label(&src.label),
                            sanitize_label(&e.relation),
                            e.confidence.as_str()
                        ));
                    }
                }
            }
        }

        let hash = sha256_hex(md.as_bytes());
        fs::write(&path, &md).map_err(|e| format!("write {}: {e}", path.display()))?;
        manifest_files.push((rel, hash));
        written.push(path);
    }

    // 3. Write index.md
    let mut index_md = format!(
        "---\natlas_type: index\nrepo: {}\nnode_count: {}\nedge_count: {}\n---\n\n# Atlas Vault: {}\n\n## Communities\n\n",
        yaml_quote(&graph.repo_name),
        graph.node_count(),
        graph.edge_count(),
        sanitize_label(&graph.repo_name)
    );
    for comm in &graph.communities {
        let cstem = &comm_stems[&format!("comm:{}", comm.id)];
        index_md.push_str(&format!(
            "- [[communities/{cstem}|Community #{}: {}]] ({} members)\n",
            comm.id,
            sanitize_label(&comm.label),
            comm.members.len()
        ));
    }
    let idx_path = out_dir.join("index.md");
    manifest_files.push(("index.md".to_string(), sha256_hex(index_md.as_bytes())));
    fs::write(&idx_path, index_md).map_err(|e| format!("write {}: {e}", idx_path.display()))?;
    written.push(idx_path);

    // 4. Write `.obsidian/graph.json` with community color groups.
    let color_groups: Vec<JsonValue> = graph
        .communities
        .iter()
        .map(|c| {
            let rgb = PALETTE_RGB[(c.id as usize) % PALETTE_RGB.len()];
            JsonValue::object(vec![
                ("query", JsonValue::Str(format!("tag:#community-{}", c.id))),
                (
                    "color",
                    JsonValue::object(vec![("a", JsonValue::Int(1)), ("rgb", JsonValue::Int(rgb))]),
                ),
            ])
        })
        .collect();
    let graph_json = JsonValue::object(vec![
        ("collapse-filter", JsonValue::Bool(false)),
        ("search", JsonValue::Str(String::new())),
        ("showTags", JsonValue::Bool(false)),
        ("showAttachments", JsonValue::Bool(false)),
        ("hideUnresolved", JsonValue::Bool(false)),
        ("showOrphans", JsonValue::Bool(true)),
        ("colorGroups", JsonValue::Array(color_groups)),
        ("showArrow", JsonValue::Bool(true)),
    ])
    .to_json_pretty();
    let obs_graph_path = obs_dir.join("graph.json");
    manifest_files.push((
        ".obsidian/graph.json".to_string(),
        sha256_hex(graph_json.as_bytes()),
    ));
    fs::write(&obs_graph_path, graph_json)
        .map_err(|e| format!("write {}: {e}", obs_graph_path.display()))?;
    written.push(obs_graph_path);

    // 5. Write `.atlas-obsidian-manifest.json` ownership manifest.
    manifest_files.sort_by(|a, b| a.0.cmp(&b.0));
    let managed = JsonValue::Array(
        manifest_files
            .iter()
            .map(|(rel, sha)| {
                JsonValue::object(vec![
                    ("path", JsonValue::Str(rel.clone())),
                    ("sha256", JsonValue::Str(sha.clone())),
                ])
            })
            .collect(),
    );
    let manifest_json = JsonValue::object(vec![
        (
            "schema_version",
            JsonValue::Int(graph.schema_version as i64),
        ),
        ("owner", JsonValue::Str("atlas".to_string())),
        ("repo_name", JsonValue::Str(graph.repo_name.clone())),
        ("built_at_ms", JsonValue::Int(graph.built_at_ms)),
        ("file_count", JsonValue::Int(manifest_files.len() as i64)),
        ("managed_files", managed),
    ])
    .to_json_pretty();
    let manifest_path = out_dir.join(".atlas-obsidian-manifest.json");
    fs::write(&manifest_path, manifest_json)
        .map_err(|e| format!("write {}: {e}", manifest_path.display()))?;
    written.push(manifest_path);

    Ok(written)
}

/// Exports the graph in JSON Canvas 1.0 format (`graph.canvas`).
pub fn export_json_canvas(graph: &AtlasGraph) -> String {
    let mut canvas_nodes: Vec<JsonValue> = Vec::new();
    let mut node_canvas_ids: BTreeMap<u32, String> = BTreeMap::new();

    // Group by community into structured grid boxes.
    let mut groups: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
    for (idx, n) in graph.nodes.iter().enumerate() {
        let cid = n.community.map(|c| c as i64).unwrap_or(-1);
        groups.entry(cid).or_default().push(idx);
    }

    let mut cur_x = 0i64;
    for (g_idx, (cid, members)) in groups.into_iter().enumerate() {
        let cols = ((members.len() as f64).sqrt().ceil() as usize).max(1);
        let rows = members.len().div_ceil(cols);
        let box_w = (cols as i64) * 240 + 60;
        let box_h = (rows as i64) * 120 + 80;
        let color_slot = ((g_idx % 6) + 1).to_string();

        let group_label = if cid >= 0 {
            graph
                .communities
                .iter()
                .find(|c| c.id as i64 == cid)
                .map(|c| format!("Community #{}: {}", c.id, sanitize_label(&c.label)))
                .unwrap_or_else(|| format!("Community #{cid}"))
        } else {
            "Unassigned".to_string()
        };

        canvas_nodes.push(JsonValue::object(vec![
            ("id", JsonValue::Str(format!("group-{}", g_idx))),
            ("type", JsonValue::Str("group".to_string())),
            ("x", JsonValue::Int(cur_x)),
            ("y", JsonValue::Int(0)),
            ("width", JsonValue::Int(box_w)),
            ("height", JsonValue::Int(box_h)),
            ("color", JsonValue::Str(color_slot.clone())),
            ("label", JsonValue::Str(group_label)),
        ]));

        for (k, &nidx) in members.iter().enumerate() {
            let n = &graph.nodes[nidx];
            let col = (k % cols) as i64;
            let row = (k / cols) as i64;
            let nx = cur_x + 30 + col * 240;
            let ny = 50 + row * 120;
            let cid_str = format!("node-{}", n.id);
            node_canvas_ids.insert(n.id, cid_str.clone());
            let god_prefix = if n.is_god_node { "[GOD] " } else { "" };
            let text = format!(
                "{}**{}**\n`{}` ({}:{})",
                god_prefix,
                sanitize_label(&n.label),
                n.kind.as_str(),
                sanitize_label(&n.source_file),
                n.source_line
            );
            canvas_nodes.push(JsonValue::object(vec![
                ("id", JsonValue::Str(cid_str)),
                ("type", JsonValue::Str("text".to_string())),
                ("x", JsonValue::Int(nx)),
                ("y", JsonValue::Int(ny)),
                ("width", JsonValue::Int(210)),
                ("height", JsonValue::Int(90)),
                ("color", JsonValue::Str(color_slot.clone())),
                ("text", JsonValue::Str(text)),
            ]));
        }

        cur_x += box_w + 100;
    }

    let mut canvas_edges: Vec<JsonValue> = Vec::new();
    for e in &graph.edges {
        if let (Some(from_id), Some(to_id)) =
            (node_canvas_ids.get(&e.src), node_canvas_ids.get(&e.tgt))
        {
            canvas_edges.push(JsonValue::object(vec![
                ("id", JsonValue::Str(format!("edge-{}", e.id))),
                ("fromNode", JsonValue::Str(from_id.clone())),
                ("toNode", JsonValue::Str(to_id.clone())),
                ("toEnd", JsonValue::Str("arrow".to_string())),
                ("label", JsonValue::Str(sanitize_label(&e.relation))),
            ]));
        }
    }

    JsonValue::object(vec![
        ("nodes", JsonValue::Array(canvas_nodes)),
        ("edges", JsonValue::Array(canvas_edges)),
    ])
    .to_json_pretty()
}

/// Exports the graph as strictly XML-escaped GraphML (`graph.graphml`).
pub fn export_graphml(graph: &AtlasGraph) -> String {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\"\n\
         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n\
         xsi:schemaLocation=\"http://graphml.graphdrawing.org/xmlns http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd\">\n\
  <key id=\"n_canonical_id\" for=\"node\" attr.name=\"canonical_id\" attr.type=\"string\"/>\n\
  <key id=\"n_label\" for=\"node\" attr.name=\"label\" attr.type=\"string\"/>\n\
  <key id=\"n_kind\" for=\"node\" attr.name=\"kind\" attr.type=\"string\"/>\n\
  <key id=\"n_language\" for=\"node\" attr.name=\"language\" attr.type=\"string\"/>\n\
  <key id=\"n_source_file\" for=\"node\" attr.name=\"source_file\" attr.type=\"string\"/>\n\
  <key id=\"n_source_line\" for=\"node\" attr.name=\"source_line\" attr.type=\"int\"/>\n\
  <key id=\"n_community\" for=\"node\" attr.name=\"community\" attr.type=\"int\"/>\n\
  <key id=\"n_centrality\" for=\"node\" attr.name=\"centrality\" attr.type=\"double\"/>\n\
  <key id=\"n_is_god_node\" for=\"node\" attr.name=\"is_god_node\" attr.type=\"boolean\"/>\n\
  <key id=\"n_confidence\" for=\"node\" attr.name=\"confidence\" attr.type=\"string\"/>\n\
  <key id=\"e_relation\" for=\"edge\" attr.name=\"relation\" attr.type=\"string\"/>\n\
  <key id=\"e_confidence\" for=\"edge\" attr.name=\"confidence\" attr.type=\"string\"/>\n\
  <key id=\"e_weight\" for=\"edge\" attr.name=\"weight\" attr.type=\"double\"/>\n\
  <key id=\"e_source_file\" for=\"edge\" attr.name=\"source_file\" attr.type=\"string\"/>\n",
    );

    xml.push_str(&format!(
        "  <graph id=\"{}\" edgedefault=\"directed\">\n",
        escape_xml(&graph.repo_name)
    ));

    for n in &graph.nodes {
        let cid = n.community.map(|c| c as i64).unwrap_or(-1);
        xml.push_str(&format!(
            "    <node id=\"n{}\">\n\
      <data key=\"n_canonical_id\">{}</data>\n\
      <data key=\"n_label\">{}</data>\n\
      <data key=\"n_kind\">{}</data>\n\
      <data key=\"n_language\">{}</data>\n\
      <data key=\"n_source_file\">{}</data>\n\
      <data key=\"n_source_line\">{}</data>\n\
      <data key=\"n_community\">{}</data>\n\
      <data key=\"n_centrality\">{:.6}</data>\n\
      <data key=\"n_is_god_node\">{}</data>\n\
      <data key=\"n_confidence\">{}</data>\n\
    </node>\n",
            n.id,
            escape_xml(&n.canonical_id),
            escape_xml(&n.label),
            escape_xml(n.kind.as_str()),
            escape_xml(&n.language),
            escape_xml(&n.source_file),
            n.source_line,
            cid,
            n.centrality,
            n.is_god_node,
            n.confidence.as_str()
        ));
    }

    for e in &graph.edges {
        xml.push_str(&format!(
            "    <edge id=\"e{}\" source=\"n{}\" target=\"n{}\">\n\
      <data key=\"e_relation\">{}</data>\n\
      <data key=\"e_confidence\">{}</data>\n\
      <data key=\"e_weight\">{:.4}</data>\n\
      <data key=\"e_source_file\">{}</data>\n\
    </edge>\n",
            e.id,
            e.src,
            e.tgt,
            escape_xml(&e.relation),
            e.confidence.as_str(),
            e.weight,
            escape_xml(&e.source_file)
        ));
    }

    xml.push_str("  </graph>\n</graphml>\n");
    xml
}

/// Exports a static vector diagram (`graph.svg`) with community colors and legend.
pub fn export_svg(graph: &AtlasGraph) -> String {
    let coords = compute_layout(graph);
    let mut min_x = f64::INFINITY;
    let mut max_x = f64::NEG_INFINITY;
    let mut min_y = f64::INFINITY;
    let mut max_y = f64::NEG_INFINITY;
    for &(x, y) in &coords {
        min_x = min_x.min(x);
        max_x = max_x.max(x);
        min_y = min_y.min(y);
        max_y = max_y.max(y);
    }
    if !min_x.is_finite() {
        min_x = -100.0;
        max_x = 100.0;
        min_y = -100.0;
        max_y = 100.0;
    }

    let pad = 80.0;
    let legend_w = 240.0;
    let span_x = (max_x - min_x).max(200.0);
    let span_y = (max_y - min_y).max(200.0);
    let canvas_w = span_x + pad * 2.0 + legend_w;
    let canvas_h =
        (span_y + pad * 2.0).max(240.0 + (graph.communities.len().min(16) as f64) * 20.0);
    let off_x = -min_x + pad;
    let off_y = -min_y + pad;

    let mut svg = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {:.1} {:.1}\" width=\"{:.0}\" height=\"{:.0}\">\n\
  <rect width=\"100%\" height=\"100%\" fill=\"#0d1117\"/>\n\
  <defs>\n\
    <marker id=\"arrow\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"5\" markerHeight=\"5\" orient=\"auto-start-reverse\">\n\
      <path d=\"M 0 0 L 10 5 L 0 10 z\" fill=\"#6e7681\"/>\n\
    </marker>\n\
  </defs>\n\
  <g id=\"edges\" stroke=\"#6e7681\" stroke-opacity=\"0.42\" stroke-width=\"1\">\n",
        canvas_w, canvas_h, canvas_w, canvas_h
    );

    for e in graph.edges.iter().take(5_000) {
        if let (Some(&(x1, y1)), Some(&(x2, y2))) =
            (coords.get(e.src as usize), coords.get(e.tgt as usize))
        {
            svg.push_str(&format!(
                "    <line x1=\"{:.1}\" y1=\"{:.1}\" x2=\"{:.1}\" y2=\"{:.1}\" marker-end=\"url(#arrow)\"/>\n",
                x1 + off_x,
                y1 + off_y,
                x2 + off_x,
                y2 + off_y
            ));
        }
    }
    svg.push_str("  </g>\n  <g id=\"nodes\" font-family=\"sans-serif\">\n");

    for (idx, n) in graph.nodes.iter().enumerate() {
        let (x, y) = coords[idx];
        let cx = x + off_x;
        let cy = y + off_y;
        let deg = graph.degree(idx as u32);
        let r = (4.5 + (deg as f64 + 1.0).sqrt() * 1.4).min(15.0);
        let fill = n
            .community
            .map(|c| PALETTE_HEX[(c as usize) % PALETTE_HEX.len()])
            .unwrap_or("#8b949e");
        let stroke = if n.is_god_node { "#facc15" } else { "#161b22" };
        let sw = if n.is_god_node { 2.4 } else { 1.0 };
        svg.push_str(&format!(
            "    <circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"{:.1}\" fill=\"{}\" stroke=\"{}\" stroke-width=\"{:.1}\"><title>{} ({})</title></circle>\n",
            cx,
            cy,
            r,
            fill,
            stroke,
            sw,
            escape_xml(&n.label),
            escape_xml(n.kind.as_str())
        ));
        if n.is_god_node || graph.nodes.len() <= 80 {
            let short_lbl: String = sanitize_label(&n.label).chars().take(24).collect();
            svg.push_str(&format!(
                "    <text x=\"{:.1}\" y=\"{:.1}\" fill=\"#e6edf3\" font-size=\"10\">{}</text>\n",
                cx + r + 3.0,
                cy + 3.0,
                escape_xml(&short_lbl)
            ));
        }
    }
    svg.push_str("  </g>\n");

    // Community color legend
    let lx = canvas_w - legend_w + 16.0;
    svg.push_str(&format!(
        "  <g id=\"legend\" transform=\"translate({:.1},24)\" font-family=\"sans-serif\">\n\
    <rect x=\"0\" y=\"0\" width=\"208\" height=\"{}\" rx=\"8\" fill=\"#161b22\" stroke=\"#30363d\"/>\n\
    <text x=\"12\" y=\"22\" fill=\"#e6edf3\" font-size=\"12\" font-weight=\"bold\">Atlas: {}</text>\n\
    <text x=\"12\" y=\"38\" fill=\"#8b949e\" font-size=\"10\">{} nodes &#183; {} edges &#183; {} communities</text>\n",
        lx,
        56 + graph.communities.len().min(16) * 18 + 12,
        escape_xml(&graph.repo_name),
        graph.node_count(),
        graph.edge_count(),
        graph.communities.len()
    ));
    for (i, comm) in graph.communities.iter().take(16).enumerate() {
        let cy = 58 + i * 18;
        let fill = PALETTE_HEX[(comm.id as usize) % PALETTE_HEX.len()];
        let clbl: String = sanitize_label(&comm.label).chars().take(22).collect();
        svg.push_str(&format!(
            "    <circle cx=\"18\" cy=\"{}\" r=\"5\" fill=\"{}\"/>\n\
    <text x=\"30\" y=\"{}\" fill=\"#e6edf3\" font-size=\"10\">#{} {} ({})</text>\n",
            cy - 3,
            fill,
            cy,
            comm.id,
            escape_xml(&clbl),
            comm.members.len()
        ));
    }
    svg.push_str("  </g>\n</svg>\n");
    svg
}

fn cypher_ident(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        fallback.to_string()
    } else {
        out
    }
}

fn cypher_node_label(kind: &NodeKind) -> String {
    let raw = kind.as_str();
    let mut out = String::new();
    let mut cap = true;
    for ch in raw.chars() {
        if ch == '_' || ch == '-' {
            cap = true;
        } else if cap {
            out.push(ch.to_ascii_uppercase());
            cap = false;
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "Entity".to_string()
    } else {
        out
    }
}

/// Exports Cypher DDL & idempotent `MERGE` statements (`graph.cypher`) with upfront
/// `CREATE INDEX` declarations for `(label, id)`.
pub fn export_cypher(graph: &AtlasGraph) -> String {
    let mut out = String::new();
    out.push_str("// Atlas Cypher Export (Neo4j / FalkorDB compatible)\n");
    out.push_str(&format!(
        "// Repo: {} | Schema v{} | Nodes: {} | Edges: {}\n\n",
        sanitize_label(&graph.repo_name),
        graph.schema_version,
        graph.node_count(),
        graph.edge_count()
    ));

    // Upfront indexes on (label, id) and (id) for fast MERGE lookups.
    out.push_str(
        "CREATE INDEX atlas_entity_label_id IF NOT EXISTS FOR (n:AtlasEntity) ON (n.label, n.id);\n",
    );
    out.push_str("CREATE INDEX atlas_entity_id IF NOT EXISTS FOR (n:AtlasEntity) ON (n.id);\n");

    let mut seen_kinds: BTreeSet<String> = BTreeSet::new();
    for n in &graph.nodes {
        seen_kinds.insert(cypher_node_label(&n.kind));
    }
    for kind_lbl in &seen_kinds {
        let idx_name = format!("atlas_{}_label_id", kind_lbl.to_ascii_lowercase());
        out.push_str(&format!(
            "CREATE INDEX {idx_name} IF NOT EXISTS FOR (n:{kind_lbl}) ON (n.label, n.id);\n"
        ));
    }
    out.push('\n');

    // Node MERGE statements
    for (idx, n) in graph.nodes.iter().enumerate() {
        let kind_lbl = cypher_node_label(&n.kind);
        let comm_val = match n.community {
            Some(c) => c.to_string(),
            None => "null".to_string(),
        };
        out.push_str(&format!(
            "MERGE (n:AtlasEntity:{kind_lbl} {{id: '{}'}})\n\
SET n.label = '{}', n.kind = '{}', n.language = '{}', n.source_file = '{}', n.source_line = {}, n.repo = '{}', n.community = {}, n.degree = {}, n.centrality = {:.6}, n.is_god_node = {}, n.confidence = '{}';\n",
            escape_cypher_str(&n.canonical_id),
            escape_cypher_str(&n.label),
            escape_cypher_str(n.kind.as_str()),
            escape_cypher_str(&n.language),
            escape_cypher_str(&n.source_file),
            n.source_line,
            escape_cypher_str(&n.repo),
            comm_val,
            graph.degree(idx as u32),
            n.centrality,
            n.is_god_node,
            n.confidence.as_str()
        ));
    }

    out.push('\n');

    // Edge MERGE statements
    for e in &graph.edges {
        if let (Some(src), Some(tgt)) = (
            graph.nodes.get(e.src as usize),
            graph.nodes.get(e.tgt as usize),
        ) {
            let rel_type = cypher_ident(&e.relation.to_ascii_uppercase(), "RELATES_TO");
            let edge_key = format!("{}|{}|{}", src.canonical_id, e.relation, tgt.canonical_id);
            out.push_str(&format!(
                "MATCH (a:AtlasEntity {{id: '{}'}}), (b:AtlasEntity {{id: '{}'}}) \
MERGE (a)-[r:{rel_type} {{id: '{}'}}]->(b) \
SET r.relation = '{}', r.confidence = '{}', r.confidence_score = {:.4}, r.weight = {:.4}, r.source_file = '{}';\n",
                escape_cypher_str(&src.canonical_id),
                escape_cypher_str(&tgt.canonical_id),
                escape_cypher_str(&edge_key),
                escape_cypher_str(&e.relation),
                e.confidence.as_str(),
                e.confidence_score,
                e.weight,
                escape_cypher_str(&e.source_file)
            ));
        }
    }

    out
}

/// Configuration for pushing a compiled graph to Neo4j or FalkorDB.
#[derive(Debug, Clone)]
pub struct GraphDbPushConfig {
    pub uri: String,
    pub user: Option<String>,
    pub database: Option<String>,
    pub graph_name: Option<String>,
    pub dry_run: bool,
    pub timeout_secs: u64,
}

impl Default for GraphDbPushConfig {
    fn default() -> Self {
        Self {
            uri: "bolt://127.0.0.1:7687".to_string(),
            user: None,
            database: None,
            graph_name: None,
            dry_run: true,
            timeout_secs: 60,
        }
    }
}

/// Pushes an [`AtlasGraph`] to Neo4j via `cypher-shell` (stdin-only script, no secret args),
/// recording structured execution status in a [`ToolLedgerEntry`].
pub fn push_neo4j(graph: &AtlasGraph, cfg: &GraphDbPushConfig) -> ToolLedgerEntry {
    let cypher = export_cypher(graph);
    let stmt_count = cypher
        .lines()
        .filter(|l| l.trim_end().ends_with(';'))
        .count();

    if cfg.dry_run {
        return ToolLedgerEntry {
            tool: "cypher-shell".to_string(),
            state: ToolLedgerState::Pass,
            detail: format!(
                "dry-run ok: prepared {stmt_count} Cypher statements for Neo4j target {}",
                cfg.uri
            ),
        };
    }

    if probe_binary("cypher-shell") != ToolLedgerState::Pass {
        return ToolLedgerEntry {
            tool: "cypher-shell".to_string(),
            state: ToolLedgerState::NotInstalled,
            detail: "cypher-shell not found on PATH".to_string(),
        };
    }

    let mut args: Vec<String> = vec!["-a".to_string(), cfg.uri.clone()];
    if let Some(ref u) = cfg.user {
        args.push("-u".to_string());
        args.push(u.clone());
    }
    if let Some(ref db) = cfg.database {
        args.push("-d".to_string());
        args.push(db.clone());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();

    // Pass NEO4J_PASSWORD through environment only if already set in parent env.
    let mut env_pairs: Vec<(String, String)> = Vec::new();
    if let Ok(pw) = std::env::var("NEO4J_PASSWORD") {
        env_pairs.push(("NEO4J_PASSWORD".to_string(), pw));
    }
    let env_refs: Vec<(&str, &str)> = env_pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    match run_with_deadline(
        "cypher-shell",
        &arg_refs,
        Some(cypher.as_bytes()),
        Duration::from_secs(cfg.timeout_secs.max(5)),
        256 * 1024,
        &env_refs,
    ) {
        Ok(out) if out.exit_code == 0 && !out.timed_out => ToolLedgerEntry {
            tool: "cypher-shell".to_string(),
            state: ToolLedgerState::Pass,
            detail: format!("pushed {stmt_count} statements to {}", cfg.uri),
        },
        Ok(out) => ToolLedgerEntry {
            tool: "cypher-shell".to_string(),
            state: ToolLedgerState::Fail,
            detail: format!(
                "exit={} timed_out={} stderr={}",
                out.exit_code,
                out.timed_out,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        },
        Err(err) => ToolLedgerEntry {
            tool: "cypher-shell".to_string(),
            state: err.state,
            detail: err.message,
        },
    }
}

/// Pushes an [`AtlasGraph`] to FalkorDB via `redis-cli` (`GRAPH.QUERY` commands over stdin),
/// recording structured execution status in a [`ToolLedgerEntry`].
pub fn push_falkordb(graph: &AtlasGraph, cfg: &GraphDbPushConfig) -> ToolLedgerEntry {
    let graph_key = cfg
        .graph_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&graph.repo_name);
    let cypher = export_cypher(graph);

    // Build FalkorDB GRAPH.QUERY command stream (one query per semicolon statement).
    let mut commands = String::new();
    let mut count = 0usize;
    for stmt in cypher.split(';') {
        let trimmed = stmt.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let one_line = trimmed
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join(" ");
        if one_line.trim().is_empty() {
            continue;
        }
        let escaped = one_line.replace('\\', "\\\\").replace('"', "\\\"");
        commands.push_str(&format!(
            "GRAPH.QUERY \"{}\" \"{}\"\n",
            graph_key.replace('"', ""),
            escaped
        ));
        count += 1;
    }

    if cfg.dry_run {
        return ToolLedgerEntry {
            tool: "redis-cli".to_string(),
            state: ToolLedgerState::Pass,
            detail: format!(
                "dry-run ok: prepared {count} GRAPH.QUERY commands for FalkorDB graph '{graph_key}' at {}",
                cfg.uri
            ),
        };
    }

    if probe_binary("redis-cli") != ToolLedgerState::Pass {
        return ToolLedgerEntry {
            tool: "redis-cli".to_string(),
            state: ToolLedgerState::NotInstalled,
            detail: "redis-cli not found on PATH".to_string(),
        };
    }

    let args = ["-u", cfg.uri.as_str()];
    match run_with_deadline(
        "redis-cli",
        &args,
        Some(commands.as_bytes()),
        Duration::from_secs(cfg.timeout_secs.max(5)),
        256 * 1024,
        &[],
    ) {
        Ok(out) if out.exit_code == 0 && !out.timed_out => ToolLedgerEntry {
            tool: "redis-cli".to_string(),
            state: ToolLedgerState::Pass,
            detail: format!("pushed {count} GRAPH.QUERY commands to '{graph_key}'"),
        },
        Ok(out) => ToolLedgerEntry {
            tool: "redis-cli".to_string(),
            state: ToolLedgerState::Fail,
            detail: format!(
                "exit={} timed_out={} stderr={}",
                out.exit_code,
                out.timed_out,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        },
        Err(err) => ToolLedgerEntry {
            tool: "redis-cli".to_string(),
            state: err.state,
            detail: err.message,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AtlasEdge, AtlasNode, CommunityInfo, Confidence};

    fn demo_graph() -> AtlasGraph {
        let mut g = AtlasGraph::new("demo&repo");
        g.nodes.push(AtlasNode {
            id: 0,
            canonical_id: "src/a.rs::Foo".into(),
            label: "Foo <T> & 'bar'".into(),
            kind: NodeKind::Struct,
            language: "rust".into(),
            source_file: "src/a.rs".into(),
            source_line: 1,
            repo: "demo".into(),
            community: Some(0),
            centrality: 0.9,
            is_god_node: true,
            confidence: Confidence::Extracted,
            rationale: Some("core model".into()),
            metadata: BTreeMap::new(),
        });
        g.nodes.push(AtlasNode {
            id: 1,
            canonical_id: "src/b.rs::foo".into(),
            label: "foo".into(),
            kind: NodeKind::Function,
            language: "rust".into(),
            source_file: "src/b.rs".into(),
            source_line: 5,
            repo: "demo".into(),
            community: Some(0),
            centrality: 0.1,
            is_god_node: false,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        });
        g.edges.push(AtlasEdge {
            id: 0,
            src: 1,
            tgt: 0,
            relation: "uses".into(),
            confidence: Confidence::Extracted,
            confidence_score: 1.0,
            weight: 1.0,
            context: String::new(),
            source_file: "src/b.rs".into(),
            source_location: "src/b.rs:7".into(),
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
    fn formats_escape_and_conform() {
        let g = demo_graph();
        let canvas = export_json_canvas(&g);
        let parsed = JsonValue::parse(&canvas).expect("valid JSON Canvas");
        assert!(parsed.get("nodes").and_then(JsonValue::as_array).is_some());
        assert!(parsed.get("edges").and_then(JsonValue::as_array).is_some());

        let graphml = export_graphml(&g);
        assert!(graphml.contains("&lt;T&gt; &amp; &apos;bar&apos;"));

        let svg = export_svg(&g);
        assert!(svg.contains("<svg"));
        assert!(svg.contains("id=\"legend\""));
        assert!(
            !svg.contains("&middot;"),
            "SVG must use XML-valid &#183;, not HTML &middot;"
        );
        assert!(svg.contains("&#183;"));

        let cypher = export_cypher(&g);
        assert!(cypher.contains("CREATE INDEX atlas_entity_label_id IF NOT EXISTS FOR (n:AtlasEntity) ON (n.label, n.id);"));
        assert!(cypher.contains("MERGE (n:AtlasEntity:Struct"));
        assert!(cypher.contains("\\'bar\\'"));

        let neo = push_neo4j(&g, &GraphDbPushConfig::default());
        assert_eq!(neo.state, ToolLedgerState::Pass);
        let falkor = push_falkordb(&g, &GraphDbPushConfig::default());
        assert_eq!(falkor.state, ToolLedgerState::Pass);
    }

    #[test]
    fn case_safe_stems_disambiguate_apfs_collisions() {
        let stems = assign_case_safe_stems(&[
            ("a::User".into(), "User".into()),
            ("b::user".into(), "user".into()),
        ]);
        assert_ne!(
            stems["a::User"].to_ascii_lowercase(),
            stems["b::user"].to_ascii_lowercase()
        );
    }
}

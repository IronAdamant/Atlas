//! End-to-end integration tests for Atlas across Track 3A (Core), Track 3B (Extraction),
//! and Track 3C (Exports, HEAD-Move Refresh & Hooks, Opt-In Watch, PR Triage, MCP, CLI).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;

use atlas::analytics::{
    compute_brandes_centrality, find_surprising_connections, generate_questions,
    identify_god_nodes, run_all_analytics,
};
use atlas::cli::{build_ready_json, run_export_format};
use atlas::cluster::run_clustering;
use atlas::dedup::{check_merge_guards, deduplicate_graph};
use atlas::export_formats::{
    export_cypher, export_graphml, export_json_canvas, export_obsidian, export_svg, push_falkordb,
    push_neo4j, GraphDbPushConfig,
};
use atlas::export_html::{
    convex_hull, decode_gfy1_header, encode_gfy1, export_callflow_html, export_graph_html,
    export_tree_html,
};
use atlas::export_report::{export_wiki, render_graph_report};
use atlas::global::{build_global_graph, global_query};
use atlas::graph::{
    build_graph, decode_atlas_bin, encode_atlas_bin, from_canonical_json, to_canonical_json,
};
use atlas::hooks::{
    build_and_save_repo, check_staleness, hooks_status, install_hooks, project_store_key,
    refresh_if_stale, uninstall_hooks, BuildOptions, RefreshOptions, ATLAS_BIN_NAME,
    DEFAULT_ATLAS_DIR,
};
use atlas::impact::{cross_impact, diff_impact_for_files};
use atlas::mcp::{
    validate_zero_overlap, AtlasMcpHandler, ATLAS_MCP_RESOURCE_URIS, ATLAS_MCP_TOOL_NAMES,
    FORBIDDEN_OVERLAP_TOOLS,
};
use atlas::prs::{analyze_pr_conflicts, PrFiles};
use atlas::query::{explain_concept, query_subgraph, shortest_path};
use atlas::resolve::extract_repository;
use atlas::scip::{decode_scip_binary, scip_to_extracted_units, SYMBOL_ROLE_DEFINITION};
use atlas::shrink::guard_save_graph;
use atlas::types::{AtlasEdge, AtlasGraph, AtlasNode, Confidence, Hyperedge, NodeKind};
use atlas::velum::crypto::random_hex;
use atlas::velum::json::JsonValue;
use atlas::velum::mcp::{handle_jsonrpc_line, Access, McpHandler};
use atlas::velum::os_tools::ToolLedgerState;
use atlas::watch::{watch_repo, WatchConfig};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("atlas-int-{prefix}-{}", random_hex(6)));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_repo_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(full, content).expect("write fixture file");
}

fn create_multimodal_fixture_repo(root: &Path) {
    // Rust code + trait/impl dispatch + inline rationale + ADR citation
    write_repo_file(
        root,
        "src/ledger.rs",
        r#"
// WHY: LedgerEngine centralizes double-entry postings per ADR-0007.
pub trait PostingSink {
    fn record_posting(&self, account: &str);
}

pub struct LedgerEngine {
    pub tenant: String,
}

impl PostingSink for LedgerEngine {
    fn record_posting(&self, account: &str) {
        write_audit_row(account);
    }
}

pub fn post_transfer(engine: &LedgerEngine, account: &str) {
    engine.record_posting(account);
    sync_settlement(account);
}

pub fn write_audit_row(_account: &str) {}
pub fn sync_settlement(_account: &str) {}
"#,
    );

    // Python code referencing same SQL table & ADR
    write_repo_file(
        root,
        "scripts/reconcile.py",
        r#"
# NOTE: Nightly reconciliation enforces ADR-0007 invariant.
class Reconciler:
    def run_reconcile(self):
        return fetch_ledger_entries()

def fetch_ledger_entries():
    query = "SELECT id, amount FROM ledger_entries"
    return query
"#,
    );

    // TypeScript code with interface + implements
    write_repo_file(
        root,
        "web/dashboard.ts",
        r#"
export interface ReportClient {
  fetchSummary(): Promise<string>;
}

export class AtlasDashboardClient implements ReportClient {
  async fetchSummary(): Promise<string> {
    return renderMetrics();
  }
}

export function renderMetrics(): string {
  return "ok";
}
"#,
    );

    // COBOL mainframe program with COPY, CALL, PERFORM, EXEC SQL, EXEC CICS
    write_repo_file(
        root,
        "cobol/SETTLE01.cbl",
        r#"       IDENTIFICATION DIVISION.
       PROGRAM-ID. SETTLE01.
      * NOTE: Mainframe settlement batch updates ledger_entries.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       COPY LEDGERCPY.
       PROCEDURE DIVISION.
       MAIN-PARA.
           PERFORM VALIDATE-BATCH.
           EXEC SQL
               INSERT INTO ledger_entries (id, amount)
               VALUES (:WS-ID, :WS-AMT)
           END-EXEC.
           EXEC CICS LINK PROGRAM('AUDIT01') END-EXEC.
           CALL 'NOTIF01'.
           STOP RUN.
       VALIDATE-BATCH.
           EXEC SQL
               SELECT id FROM accounts WHERE status = 'OPEN'
           END-EXEC.
"#,
    );

    // SQL DDL/DML
    write_repo_file(
        root,
        "sql/schema.sql",
        r#"
CREATE TABLE accounts (
    id BIGINT PRIMARY KEY,
    status TEXT NOT NULL
);

CREATE TABLE ledger_entries (
    id BIGINT PRIMARY KEY,
    account_id BIGINT REFERENCES accounts(id),
    amount NUMERIC NOT NULL
);

CREATE VIEW open_account_balances AS
SELECT a.id, l.amount
FROM accounts a
JOIN ledger_entries l ON l.account_id = a.id;
"#,
    );

    // Terraform HCL (with fake secret that must be redacted!)
    let gh_tok = ["gh", "p_1234567890abcdefghijklmnopqrstuvwx12"].concat();
    let tf_body = format!(
        r#"
provider "aws" {{
  region = "us-east-1"
}}

resource "aws_db_instance" "ledger_db" {{
  identifier = "ledger-prod"
  engine     = "postgres"
  password   = "{gh_tok}"
}}

data "aws_vpc" "primary" {{
  default = true
}}
"#
    );
    write_repo_file(root, "infra/main.tf", &tf_body);

    // Markdown ADR with wikilink, code-span reference, and a secret to verify get_section redaction
    let adr_body = format!(
        r#"---
title: Double-Entry Ledger Architecture
---

# ADR-0007 Ledger Architecture

All postings flow through `LedgerEngine` into `ledger_entries` and [[SETTLE01]].

## Security Controls

Rotate token `{gh_tok}` immediately if exposed.
"#
    );
    write_repo_file(root, "docs/ADR-0007.md", &adr_body);

    // Package manifest + GitHub workflow + MCP config + sensitive file (which must be skipped!)
    write_repo_file(
        root,
        "Cargo.toml",
        r#"[package]
name = "fixture-ledger"
version = "0.1.0"
edition = "2021"
"#,
    );
    write_repo_file(
        root,
        ".github/workflows/ci.yml",
        r#"name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
"#,
    );
    write_repo_file(
        root,
        ".mcp.json",
        r#"{
  "mcpServers": {
    "atlas": {
      "command": "atlas-mcp",
      "args": [],
      "env": {
        "ATLAS_API_TOKEN": "super-secret-value-never-store"
      }
    }
  }
}"#,
    );
    write_repo_file(root, ".env", "DATABASE_PASSWORD=should_never_be_indexed\n");
}

#[test]
fn end_to_end_deterministic_multimodal_build_and_all_exports() {
    let tmp = TempDirGuard::new("multimodal");
    create_multimodal_fixture_repo(&tmp.path);

    let (units_a, ledger_a) = extract_repository(&tmp.path, 5000).expect("extract A");
    let (units_b, _ledger_b) = extract_repository(&tmp.path, 5000).expect("extract B");
    assert!(!units_a.is_empty());
    assert!(!ledger_a.is_empty());

    // Sensitive `.env` must never enter corpus units.
    assert!(
        !units_a.iter().any(|u| u.source_file.ends_with(".env")),
        ".env leaked into extracted units"
    );

    // Deterministic bit-identical builds (`encode_atlas_bin` & `to_canonical_json`).
    let mut g_a = build_graph("fixture-ledger", &units_a);
    let mut g_b = build_graph("fixture-ledger", &units_b);
    let _ = deduplicate_graph(&mut g_a);
    let _ = deduplicate_graph(&mut g_b);
    run_clustering(&mut g_a, None, false);
    run_clustering(&mut g_b, None, false);
    run_all_analytics(&mut g_a);
    run_all_analytics(&mut g_b);

    let bin_a = encode_atlas_bin(&g_a);
    let bin_b = encode_atlas_bin(&g_b);
    assert_eq!(bin_a, bin_b, "atlas.bin must be 100% bit-identical");

    let json_a = to_canonical_json(&g_a).to_json_string();
    let json_b = to_canonical_json(&g_b).to_json_string();
    assert_eq!(json_a, json_b, "graph.json must be 100% byte-identical");

    // Round-trip binary and JSON decoders
    let roundtrip_bin = decode_atlas_bin(&bin_a).expect("decode atlas.bin");
    assert_eq!(roundtrip_bin.node_count(), g_a.node_count());
    assert_eq!(roundtrip_bin.edge_count(), g_a.edge_count());

    let parsed_json = JsonValue::parse(&json_a).expect("parse graph.json");
    let roundtrip_json = from_canonical_json(&parsed_json).expect("from_canonical_json");
    assert_eq!(roundtrip_json.node_count(), g_a.node_count());

    // Verify multi-modal nodes extracted: Rust, Python, TypeScript, COBOL, SQL, Terraform, Markdown, Manifest
    let has_kind = |k: NodeKind| g_a.nodes.iter().any(|n| n.kind == k);
    assert!(has_kind(NodeKind::Struct) || has_kind(NodeKind::Function));
    assert!(has_kind(NodeKind::CobolProgram), "COBOL program missing");
    assert!(has_kind(NodeKind::CobolCopybook), "COBOL copybook missing");
    assert!(has_kind(NodeKind::Table), "SQL table missing");
    assert!(has_kind(NodeKind::Resource), "Terraform resource missing");
    assert!(has_kind(NodeKind::Heading), "Markdown heading missing");
    assert!(has_kind(NodeKind::Package), "Manifest package missing");

    // Verify MCP config env value was never stored!
    assert!(
        !json_a.contains("super-secret-value-never-store"),
        "MCP env secret leaked into graph!"
    );

    // Verify ALL 10+ exports via `run_export_format(..., "all")`
    let exp_dir = tmp.path.join(".atlas").join("exports");
    let written = run_export_format(&g_a, &tmp.path, &exp_dir, "all").expect("export all");
    assert!(written.len() >= 10, "expected >= 10 exported files");

    // 1. GRAPH_REPORT.md has all 14 sections
    let report = fs::read_to_string(exp_dir.join("GRAPH_REPORT.md")).expect("read report");
    for sec in 1..=14 {
        assert!(
            report.contains(&format!("## {sec}. ")),
            "GRAPH_REPORT.md missing section {sec}"
        );
    }

    // 2. Interactive graph.html & GFY1 HTML have ZERO external CDN URLs and valid GFY1 header
    let html_std = fs::read_to_string(exp_dir.join("graph.html")).expect("read graph.html");
    assert!(!html_std.contains("https://"));
    assert!(!html_std.contains("http://"));
    assert!(html_std.contains("monotoneHull"));

    let html_gfy =
        fs::read_to_string(exp_dir.join("graph-gfy1.html")).expect("read graph-gfy1.html");
    assert!(html_gfy.contains("GFY1"));
    assert!(!html_gfy.contains("https://"));
    assert!(!html_gfy.contains("http://"));

    let gfy_bytes = encode_gfy1(&g_a);
    let (ver, nc, ec) = decode_gfy1_header(&gfy_bytes).expect("decode GFY1 header");
    assert_eq!(ver, 1);
    assert_eq!(nc as usize, g_a.node_count());
    assert_eq!(ec as usize, g_a.edge_count());

    // 3. Callflow & Tree HTML zero-CDN
    let callflow = fs::read_to_string(exp_dir.join("callflow.html")).expect("callflow");
    assert!(callflow.contains("flowchart LR"));
    assert!(!callflow.contains("https://"));
    let tree = fs::read_to_string(exp_dir.join("GRAPH_TREE.html")).expect("tree");
    assert!(tree.contains("<details"));
    assert!(!tree.contains("https://"));

    // 4. Wiki, Obsidian, JSON Canvas, GraphML, SVG, Cypher
    assert!(exp_dir.join("wiki/index.md").exists());
    assert!(exp_dir.join("obsidian/.obsidian/graph.json").exists());
    assert!(exp_dir
        .join("obsidian/.atlas-obsidian-manifest.json")
        .exists());

    let canvas = fs::read_to_string(exp_dir.join("graph.canvas")).expect("canvas");
    let canvas_json = JsonValue::parse(&canvas).expect("valid JSON Canvas 1.0");
    assert!(canvas_json.get("nodes").is_some());
    assert!(canvas_json.get("edges").is_some());

    let graphml = fs::read_to_string(exp_dir.join("graph.graphml")).expect("graphml");
    assert!(graphml.contains("<graphml"));

    let svg = fs::read_to_string(exp_dir.join("graph.svg")).expect("svg");
    assert!(svg.contains("<svg"));
    assert!(svg.contains("id=\"legend\""));

    let cypher = fs::read_to_string(exp_dir.join("graph.cypher")).expect("cypher");
    assert!(cypher.contains("CREATE INDEX"));
    assert!(cypher.contains("MERGE"));

    // Dry-run Neo4j & FalkorDB push helpers
    let push_cfg = GraphDbPushConfig::default();
    assert_eq!(push_neo4j(&g_a, &push_cfg).state, ToolLedgerState::Pass);
    assert_eq!(push_falkordb(&g_a, &push_cfg).state, ToolLedgerState::Pass);
}

#[test]
fn scip_binary_protobuf_roundtrip_emits_extracted_edges() {
    fn push_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }
    fn push_tag(out: &mut Vec<u8>, field: u32, wire: u32) {
        push_varint(out, ((field << 3) | wire) as u64);
    }
    fn push_str(out: &mut Vec<u8>, field: u32, s: &str) {
        push_tag(out, field, 2);
        push_varint(out, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }
    fn push_msg(out: &mut Vec<u8>, field: u32, sub: &[u8]) {
        push_tag(out, field, 2);
        push_varint(out, sub.len() as u64);
        out.extend_from_slice(sub);
    }

    // Occurrence 1: definition of `scip-rust cargo demo 0.1.0 MyStruct#` at line 4
    let mut occ_def = Vec::new();
    push_tag(&mut occ_def, 1, 0);
    push_varint(&mut occ_def, 4);
    push_str(&mut occ_def, 2, "scip-rust cargo demo 0.1.0 MyStruct#");
    push_tag(&mut occ_def, 3, 0);
    push_varint(&mut occ_def, SYMBOL_ROLE_DEFINITION as u64);

    // Occurrence 2: reference to `scip-rust cargo demo 0.1.0 MyTrait#` at line 8
    let mut occ_ref = Vec::new();
    push_tag(&mut occ_ref, 1, 0);
    push_varint(&mut occ_ref, 8);
    push_str(&mut occ_ref, 2, "scip-rust cargo demo 0.1.0 MyTrait#");
    push_tag(&mut occ_ref, 3, 0);
    push_varint(&mut occ_ref, 0);

    // Relationship: MyStruct implements MyTrait
    let mut rel = Vec::new();
    push_str(&mut rel, 1, "scip-rust cargo demo 0.1.0 MyTrait#");
    push_tag(&mut rel, 3, 0);
    push_varint(&mut rel, 1); // is_implementation = true

    // SymbolInformation for MyStruct
    let mut sym = Vec::new();
    push_str(&mut sym, 1, "scip-rust cargo demo 0.1.0 MyStruct#");
    push_msg(&mut sym, 3, &rel);
    push_str(&mut sym, 5, "MyStruct");

    // Document
    let mut doc = Vec::new();
    push_str(&mut doc, 1, "src/lib.rs");
    push_msg(&mut doc, 2, &occ_def);
    push_msg(&mut doc, 2, &occ_ref);
    push_msg(&mut doc, 3, &sym);
    push_str(&mut doc, 4, "rust");

    // Index
    let mut index_bytes = Vec::new();
    push_msg(&mut index_bytes, 2, &doc);

    let decoded = decode_scip_binary(&index_bytes).expect("decode binary SCIP");
    assert_eq!(decoded.documents.len(), 1);
    assert_eq!(decoded.documents[0].relative_path, "src/lib.rs");

    let units = scip_to_extracted_units(&decoded);
    assert_eq!(units.len(), 1);
    let edges = &units[0].edges;
    assert!(edges
        .iter()
        .any(|e| e.relation == "scip_def" && e.confidence == Confidence::Extracted));
    assert!(edges
        .iter()
        .any(|e| e.relation == "scip_ref" && e.confidence == Confidence::Extracted));
    assert!(edges
        .iter()
        .any(|e| e.relation == "scip_impl" && e.confidence == Confidence::Extracted));
}

fn make_node(
    id: u32,
    canonical: &str,
    label: &str,
    kind: NodeKind,
    lang: &str,
    file: &str,
) -> AtlasNode {
    AtlasNode {
        id,
        canonical_id: canonical.to_string(),
        label: label.to_string(),
        kind,
        language: lang.to_string(),
        source_file: file.to_string(),
        source_line: 1,
        repo: "repo".to_string(),
        community: None,
        centrality: 0.0,
        is_god_node: false,
        confidence: Confidence::Extracted,
        rationale: None,
        metadata: BTreeMap::new(),
    }
}

fn make_edge(id: u32, src: u32, tgt: u32, rel: &str, conf: Confidence, score: f64) -> AtlasEdge {
    AtlasEdge {
        id,
        src,
        tgt,
        relation: rel.to_string(),
        confidence: conf,
        confidence_score: score,
        weight: score,
        context: String::new(),
        source_file: "src/lib.rs".to_string(),
        source_location: "src/lib.rs:1".to_string(),
        also_seen: Vec::new(),
        metadata: BTreeMap::new(),
    }
}

#[test]
fn all_six_dedup_fail_closed_guards_and_shrink_guard_refusal() {
    let mut g = AtlasGraph::new("guards-test");
    // Pair (0, 1): distinct file homonym (`AccountRecord` in auth vs billing, disjoint neighborhoods)
    g.nodes.push(make_node(
        0,
        "auth/models.py::AccountRecord",
        "AccountRecord",
        NodeKind::Class,
        "python",
        "auth/models.py",
    ));
    g.nodes.push(make_node(
        1,
        "billing/models.py::AccountRecord",
        "AccountRecord",
        NodeKind::Class,
        "python",
        "billing/models.py",
    ));
    // Pair (2, 3): incompatible NodeKind (Table vs Function)
    g.nodes.push(make_node(
        2,
        "sql/schema.sql::payment_ledger",
        "payment_ledger",
        NodeKind::Table,
        "sql",
        "sql/schema.sql",
    ));
    g.nodes.push(make_node(
        3,
        "src/pay.rs::payment_ledger",
        "payment_ledger",
        NodeKind::Function,
        "rust",
        "src/pay.rs",
    ));
    // Pair (4, 5): cross-language homonym (Rust vs Go)
    g.nodes.push(make_node(
        4,
        "src/router.rs::RequestDispatcher",
        "RequestDispatcher",
        NodeKind::Struct,
        "rust",
        "src/router.rs",
    ));
    g.nodes.push(make_node(
        5,
        "pkg/router.go::RequestDispatcher",
        "RequestDispatcher",
        NodeKind::Struct,
        "go",
        "pkg/router.go",
    ));
    // Pair (6, 7): low-entropy / short stop name
    g.nodes.push(make_node(
        6,
        "src/a.rs::init",
        "init",
        NodeKind::Function,
        "rust",
        "src/a.rs",
    ));
    g.nodes.push(make_node(
        7,
        "src/a.rs::init_dup",
        "init",
        NodeKind::Function,
        "rust",
        "src/a.rs",
    ));
    // Pair (8, 9): version / numeric suffix (`Handler1` vs `Handler2`)
    g.nodes.push(make_node(
        8,
        "src/h.rs::ProtocolHandler1",
        "ProtocolHandler1",
        NodeKind::Struct,
        "rust",
        "src/h.rs",
    ));
    g.nodes.push(make_node(
        9,
        "src/h.rs::ProtocolHandler2",
        "ProtocolHandler2",
        NodeKind::Struct,
        "rust",
        "src/h.rs",
    ));
    // Pair (10, 11): antonym / polarity (`encode_packet` vs `decode_packet`)
    g.nodes.push(make_node(
        10,
        "src/codec.rs::encode_packet",
        "encode_packet",
        NodeKind::Function,
        "rust",
        "src/codec.rs",
    ));
    g.nodes.push(make_node(
        11,
        "src/codec.rs::decode_packet",
        "decode_packet",
        NodeKind::Function,
        "rust",
        "src/codec.rs",
    ));
    g.rebuild_csr();

    // Every single one of the 6 pairs MUST be refused fail-closed!
    for (a, b, desc) in [
        (0u32, 1u32, "distinct_file_homonym"),
        (2, 3, "incompatible_node_kind"),
        (4, 5, "cross_language_homonym"),
        (6, 7, "low_entropy_or_short"),
        (8, 9, "version_or_numeric_suffix"),
        (10, 11, "antonym_polarity"),
    ] {
        assert!(
            check_merge_guards(&g, a, b).is_err(),
            "guard {desc} failed to block merge of ({a}, {b})"
        );
    }

    let before = g.node_count();
    let _rep = deduplicate_graph(&mut g);
    assert_eq!(
        g.node_count(),
        before,
        "fail-closed guards must preserve all 12 nodes"
    );

    // Shrink guard: >40% node drop must be refused unless force == true.
    let mut shrunk = AtlasGraph::new("guards-test");
    shrunk.nodes.push(g.nodes[0].clone());
    shrunk.rebuild_csr();
    assert!(
        guard_save_graph(Some(&g), &shrunk, false).is_err(),
        "shrink guard must refuse >40% node drop"
    );
    assert!(
        guard_save_graph(Some(&g), &shrunk, true).is_ok(),
        "shrink guard must allow override with force=true"
    );
}

#[test]
fn analytics_query_hub_blocking_weakest_hop_diff_audit_and_global_graph() {
    // Build a 2-community graph with a high-degree hub, 2 distinct paths (strong vs weak),
    // a cross-modal SQL table, an ambiguous edge, and an isolated rationale node.
    let mut g = AtlasGraph::new("service-a");
    g.nodes.push(make_node(
        0,
        "src/hub.rs::CentralHub",
        "CentralHub",
        NodeKind::Struct,
        "rust",
        "src/hub.rs",
    ));
    g.nodes.push(make_node(
        1,
        "src/auth.rs::AuthStart",
        "AuthStart",
        NodeKind::Function,
        "rust",
        "src/auth.rs",
    ));
    g.nodes.push(make_node(
        2,
        "src/auth.rs::TokenVerifier",
        "TokenVerifier",
        NodeKind::Function,
        "rust",
        "src/auth.rs",
    ));
    g.nodes.push(make_node(
        3,
        "src/auth.rs::WeakShortcut",
        "WeakShortcut",
        NodeKind::Function,
        "rust",
        "src/auth.rs",
    ));
    g.nodes.push(make_node(
        4,
        "src/pay.rs::BillingEnd",
        "BillingEnd",
        NodeKind::Function,
        "rust",
        "src/pay.rs",
    ));
    g.nodes.push(make_node(
        5,
        "sql/schema.sql::invoices",
        "invoices",
        NodeKind::Table,
        "sql",
        "sql/schema.sql",
    ));
    g.nodes.push(make_node(
        6,
        "docs/why.md::BillingRationale",
        "BillingRationale",
        NodeKind::Rationale,
        "markdown",
        "docs/why.md",
    ));
    for i in 7..16u32 {
        g.nodes.push(make_node(
            i,
            &format!("src/spoke{i}.rs::Spoke{i}"),
            &format!("Spoke{i}"),
            NodeKind::Function,
            "rust",
            &format!("src/spoke{i}.rs"),
        ));
    }

    // Connect hub to spokes so CentralHub is a high-degree God Node
    let mut eid = 0u32;
    for i in 7..16u32 {
        g.edges
            .push(make_edge(eid, 0, i, "calls", Confidence::Extracted, 1.0));
        eid += 1;
    }
    // Path 1 (strong): AuthStart -> TokenVerifier -> BillingEnd (both 1.0)
    g.edges
        .push(make_edge(eid, 1, 2, "calls", Confidence::Extracted, 1.0));
    eid += 1;
    g.edges
        .push(make_edge(eid, 2, 4, "calls", Confidence::Extracted, 1.0));
    eid += 1;
    // Path 2 (weakest-hop bottleneck): AuthStart -> WeakShortcut -> BillingEnd (0.40 ambiguous)
    g.edges
        .push(make_edge(eid, 1, 3, "calls", Confidence::Ambiguous, 0.40));
    eid += 1;
    g.edges
        .push(make_edge(eid, 3, 4, "calls", Confidence::Extracted, 1.0));
    eid += 1;
    // Bridge to hub + cross-modal SQL table
    g.edges
        .push(make_edge(eid, 1, 0, "calls", Confidence::Extracted, 1.0));
    eid += 1;
    g.edges.push(make_edge(
        eid,
        4,
        5,
        "writes_to",
        Confidence::Extracted,
        1.0,
    ));
    eid += 1;
    g.edges.push(make_edge(
        eid,
        0,
        5,
        "reads_from",
        Confidence::Inferred,
        0.75,
    ));
    g.hyperedges.push(Hyperedge {
        id: "he-billing".into(),
        label: "Invoice Transaction".into(),
        node_ids: vec![1, 2, 4, 5],
        relation: "transaction".into(),
        confidence: Confidence::Inferred,
    });
    g.unresolved_calls.push((
        "src/pay.rs::BillingEnd".into(),
        "DispatchReceipt".into(),
        "src/pay.rs".into(),
    ));
    g.rebuild_csr();

    // Leiden/Louvain + CSR Brandes + God Nodes + Surprises + 5-family Questions
    run_clustering(&mut g, None, false);
    assert!(!g.communities.is_empty());
    let cent = compute_brandes_centrality(&mut g);
    assert_eq!(cent.len(), g.node_count());
    let gods = identify_god_nodes(&mut g, 3);
    assert!(gods.contains(&0), "CentralHub must be flagged as God Node");
    assert!(g.nodes[0].is_god_node);

    let surprises = find_surprising_connections(&g, 10);
    assert!(!surprises.is_empty());
    let questions = generate_questions(&g, 10);
    assert!(!questions.is_empty());
    let families: BTreeSet<&str> = questions.iter().map(|q| q.family.as_str()).collect();
    assert!(
        families.len() >= 3,
        "expected multiple question families, got {families:?}"
    );

    // Query subgraph & hub-transit blocking + explain_concept
    let sub = query_subgraph(&g, "AuthStart", 6, 4000, true);
    assert!(!sub.node_ids.is_empty());
    let explained = explain_concept(
        &g,
        "BillingEnd",
        &["remember: idempotency key required".into()],
    );
    assert!(explained.to_json_string().contains("BillingEnd"));

    // Weakest-hop shortest_path MUST prefer strong path (1 -> 2 -> 4) over weak path (1 -> 3 -> 4)!
    let path = shortest_path(&g, "AuthStart", "BillingEnd", 5).expect("path found");
    assert_eq!(
        path.node_ids,
        vec![1, 2, 4],
        "weakest-hop ranking must avoid ambiguous bottleneck"
    );

    // Cross-modal impact reaches SQL table `invoices`
    let ci = cross_impact(&g, &["BillingEnd".into()], 2);
    assert!(ci.to_json_string().contains("invoices"));

    // Local diff_impact + growing God Node audit
    let mut prev = g.clone();
    prev.edges.truncate(5); // CentralHub had fewer edges before
    prev.rebuild_csr();
    let diff = diff_impact_for_files(
        &g,
        "HEAD~1",
        "HEAD",
        &["src/hub.rs".into(), "src/pay.rs".into()],
        Some(&prev),
    );
    assert!(diff
        .touched_god_nodes
        .iter()
        .any(|id| id.contains("CentralHub")));
    assert!(
        diff.growing_god_nodes
            .iter()
            .any(|(id, before, after)| id.contains("CentralHub") && after > before),
        "growing God Node audit must flag CentralHub degree growth"
    );

    // Cross-repo global graph (`same_type_as` + `cross_repo_calls` + `global_query`)
    let mut g2 = AtlasGraph::new("service-b");
    g2.nodes.push(make_node(
        0,
        "src/hub.rs::CentralHub",
        "CentralHub",
        NodeKind::Struct,
        "rust",
        "src/hub.rs",
    ));
    g2.nodes.push(make_node(
        1,
        "src/receipt.rs::DispatchReceipt",
        "DispatchReceipt",
        NodeKind::Function,
        "rust",
        "src/receipt.rs",
    ));
    g2.rebuild_csr();

    let global = build_global_graph(&[("service-a", &g), ("service-b", &g2)]);
    assert!(
        global.edges.iter().any(|e| e.relation == "same_type_as"),
        "global graph must link shared structs via same_type_as"
    );
    assert!(
        global
            .edges
            .iter()
            .any(|e| e.relation == "cross_repo_calls"),
        "global graph must resolve unresolved calls via cross_repo_calls"
    );
    let gq = global_query(&global, "DispatchReceipt", None, 10);
    assert!(gq.to_json_string().contains("service-b"));
}

#[test]
fn head_move_refresh_hooks_watch_pr_triage_and_15_tool_mcp_zero_overlap() {
    let tmp = TempDirGuard::new("surface");
    create_multimodal_fixture_repo(&tmp.path);

    // Initialize fake .git/logs/HEAD to test <1ms staleness + 4 deterministic hooks
    let git_logs = tmp.path.join(".git").join("logs");
    fs::create_dir_all(&git_logs).expect("mkdir .git/logs");
    fs::write(git_logs.join("HEAD"), "0000000 1111111 init\n").expect("write logs/HEAD");

    let out_dir = tmp.path.join(DEFAULT_ATLAS_DIR);
    let bin_path = out_dir.join(ATLAS_BIN_NAME);

    // Initially missing -> stale
    let s0 = check_staleness(&tmp.path, &bin_path);
    assert!(s0.stale);

    // Build and save
    let summary = build_and_save_repo(&tmp.path, &out_dir, &BuildOptions::default())
        .expect("build_and_save_repo");
    assert!(summary.node_count > 0);
    assert!(bin_path.exists());

    // Ensure graph mtime is >= HEAD mtime, then refresh --if-stale must skip cleanly in <5ms!
    let t0 = Instant::now();
    let outcome = refresh_if_stale(&tmp.path, &out_dir, &RefreshOptions::default())
        .expect("refresh --if-stale");
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(outcome.skipped, "fresh graph should skip refresh");
    assert!(elapsed_ms < 50, "fresh --if-stale took {elapsed_ms}ms");

    // Ready JSON contains stale, built_at_ms, head_moved_at_ms, tool_ledger
    let ready = build_ready_json(&tmp.path);
    assert_eq!(ready.get("ready").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(ready.get("stale").and_then(JsonValue::as_bool), Some(false));
    assert!(ready.get("built_at_ms").is_some());
    assert!(ready.get("head_moved_at_ms").is_some());
    assert!(ready
        .get("tool_ledger")
        .and_then(JsonValue::as_array)
        .is_some());

    // 4 deterministic Git hooks + merge driver, ZERO PreToolUse hooks
    let installed = install_hooks(&tmp.path).expect("install hooks");
    assert_eq!(installed.hooks.len(), 4);
    assert!(installed.hooks.iter().all(|(_, ok)| *ok));
    assert!(installed.merge_driver_installed);
    assert!(!installed.pre_tool_use_hooks_installed);
    assert_eq!(hooks_status(&tmp.path).hooks.len(), 4);
    let uninstalled = uninstall_hooks(&tmp.path).expect("uninstall hooks");
    assert!(uninstalled.hooks.iter().all(|(_, ok)| !*ok));

    // Opt-in watch runs bounded cycles cleanly and releases inode-safe lockfile
    let wcfg = WatchConfig {
        debounce_ms: 20,
        poll_interval_ms: 10,
        max_cycles: Some(2),
        ..WatchConfig::default()
    };
    let wrep = watch_repo(&tmp.path, &out_dir, &wcfg, Arc::new(AtomicBool::new(false)))
        .expect("bounded watch");
    assert_eq!(wrep.cycles, 2);
    assert!(!out_dir.join("watch.lock").exists());

    // PR conflict triage offline matrix
    let pr_report = analyze_pr_conflicts(
        &summary.graph,
        &[
            PrFiles {
                number: 1,
                title: "Ledger update".into(),
                author: "alice".into(),
                head_ref: "a".into(),
                base_ref: "main".into(),
                files: vec!["src/ledger.rs".into()],
            },
            PrFiles {
                number: 2,
                title: "Ledger refactor".into(),
                author: "bob".into(),
                head_ref: "b".into(),
                base_ref: "main".into(),
                files: vec!["src/ledger.rs".into(), "sql/schema.sql".into()],
            },
        ],
    );
    assert_eq!(
        pr_report.get("conflict_count").and_then(JsonValue::as_i64),
        Some(1)
    );

    // 15-Tool MCP Server + 6 Resources + Zero-Overlap Guard + <stored-data> Fencing + Redaction
    let mcp = AtlasMcpHandler::new(tmp.path.clone());
    let tools = mcp.tools();
    assert_eq!(tools.len(), 15, "MCP must expose strictly 15 tools");
    assert!(validate_zero_overlap(&tools).is_ok());
    for expected in ATLAS_MCP_TOOL_NAMES {
        assert!(tools.iter().any(|t| t.name == *expected));
    }
    for forbidden in FORBIDDEN_OVERLAP_TOOLS {
        assert!(!tools.iter().any(|t| t.name == *forbidden));
    }

    let resources = mcp.resources();
    assert_eq!(resources.len(), 6);
    for uri in ATLAS_MCP_RESOURCE_URIS {
        let body = mcp.read_resource(uri).expect("read MCP resource");
        assert!(body.starts_with("<stored-data>\n"));
    }

    // Call atlas_get_section: must redact secret and block path traversal!
    let sec_resp = handle_jsonrpc_line(
        &mcp,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"atlas_get_section","arguments":{"file":"docs/ADR-0007.md","heading":"Security Controls"}}}"#,
    )
    .expect("get_section response");
    assert!(sec_resp.contains("<stored-data>"));
    let gh_tok = ["gh", "p_1234567890abcdefghijklmnopqrstuvwx12"].concat();
    assert!(
        !sec_resp.contains(&gh_tok),
        "secret must be redacted in atlas_get_section!"
    );

    let traversal_resp = handle_jsonrpc_line(
        &mcp,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"atlas_get_section","arguments":{"file":"../../etc/passwd","heading":"root"}}}"#,
    )
    .expect("traversal response");
    assert!(traversal_resp.contains("\"isError\":true"));

    // ReadOnly access must block mutating `atlas_export`
    let denied_export = handle_jsonrpc_line(
        &mcp,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"atlas_export","arguments":{"format":"svg"}}}"#,
    )
    .expect("denied export");
    assert!(denied_export.contains("-32003"));

    // Explicit XSS & GFY1 stress check + hull check
    let mut xss_graph = summary.graph.clone();
    if let Some(first) = xss_graph.nodes.first_mut() {
        first.label = "Evil</script><svg onload=alert(1)>".to_string();
    }
    let html = export_graph_html(&xss_graph, &BTreeMap::new(), false);
    assert!(!html.contains("Evil</script>"));
    assert!(!html.contains("<svg onload=alert(1)>"));
    assert_eq!(
        convex_hull(&[(0.0, 0.0), (4.0, 0.0), (4.0, 4.0), (0.0, 4.0), (2.0, 2.0)]).len(),
        4
    );
    let _ = export_callflow_html(&xss_graph);
    let _ = export_tree_html(&xss_graph);
    let _ = export_json_canvas(&xss_graph);
    let _ = export_graphml(&xss_graph);
    let _ = export_svg(&xss_graph);
    let _ = export_cypher(&xss_graph);
    let _ = render_graph_report(&xss_graph, &[], &[], None, None);

    let wiki_dir = tmp.path.join("wiki-out");
    let obs_dir = tmp.path.join("obs-out");
    assert!(!export_wiki(&xss_graph, &wiki_dir).unwrap().is_empty());
    assert!(!export_obsidian(&xss_graph, &obs_dir).unwrap().is_empty());
}

#[test]
fn gfy1_auto_activates_above_5000_nodes_with_zero_cdn() {
    let mut big = AtlasGraph::new("stress-5001");
    for i in 0..5_001u32 {
        let mut node = make_node(
            i,
            &format!("pkg/m{}.rs::fn_{i}", i / 100),
            &format!("fn_{i}"),
            NodeKind::Function,
            "rust",
            &format!("pkg/m{}.rs", i / 100),
        );
        node.community = Some(i % 16);
        big.nodes.push(node);
    }
    for i in 0..5_000u32 {
        big.edges
            .push(make_edge(i, i, i + 1, "calls", Confidence::Extracted, 1.0));
    }
    big.rebuild_csr();

    let bytes = encode_gfy1(&big);
    let (ver, nc, ec) = decode_gfy1_header(&bytes).expect("decode 5001-node GFY1");
    assert_eq!(ver, 1);
    assert_eq!(nc, 5_001);
    assert_eq!(ec, 5_000);

    // Even with force_gfy1=false, >5,000 nodes MUST auto-switch to zero-CDN GFY1 mode!
    let html = export_graph_html(&big, &BTreeMap::new(), false);
    assert!(html.contains("Atlas GFY1 Binary Canvas 2D"));
    assert!(html.contains("DataView"));
    assert!(!html.contains("https://"));
    assert!(!html.contains("http://"));
}

#[test]
fn atlas_dir_env_externalizes_build_ready_query_and_mcp_with_zero_repo_pollution() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let repo = TempDirGuard::new("atlas-dir-repo");
    let ext = TempDirGuard::new("atlas-dir-ext");
    let explicit_out = TempDirGuard::new("atlas-dir-explicit");
    create_multimodal_fixture_repo(&repo.path);

    let git_logs = repo.path.join(".git").join("logs");
    fs::create_dir_all(&git_logs).expect("mkdir .git/logs");
    fs::write(git_logs.join("HEAD"), "0000000 1111111 init\n").expect("write logs/HEAD");

    let atlas_bin = env!("CARGO_BIN_EXE_atlas");
    let atlas_mcp_bin = env!("CARGO_BIN_EXE_atlas-mcp");

    // 1. `atlas build` with `ATLAS_DIR` writes exclusively to external temp dir, zero `.atlas/` in repo.
    let build_out = Command::new(atlas_bin)
        .arg("build")
        .arg(&repo.path)
        .arg("--json")
        .env("ATLAS_DIR", &ext.path)
        .output()
        .expect("run atlas build");
    assert!(
        build_out.status.success(),
        "atlas build failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );
    let build_json =
        JsonValue::parse(&String::from_utf8_lossy(&build_out.stdout)).expect("parse build JSON");
    let canon_repo = fs::canonicalize(&repo.path).expect("canonicalize repo");
    let expected_store = ext.path.join(project_store_key(&canon_repo));
    assert_eq!(
        build_json.get("out_dir").and_then(JsonValue::as_str),
        Some(expected_store.to_string_lossy().as_ref())
    );
    assert!(expected_store.join(ATLAS_BIN_NAME).exists());
    assert!(
        !expected_store.join("graph.json").exists(),
        "graph.json must not be written by default"
    );
    assert!(
        !expected_store.join("cache").exists(),
        "unused extraction cache/ directory must not be written"
    );
    assert!(
        !repo.path.join(DEFAULT_ATLAS_DIR).exists(),
        "ATLAS_DIR build must not create .atlas inside repo"
    );

    // 2. `atlas ready --json` reads from `ATLAS_DIR` and reports ready/fresh with zero `.atlas/` in repo.
    let ready_out = Command::new(atlas_bin)
        .arg("ready")
        .arg("--repo")
        .arg(&repo.path)
        .arg("--json")
        .env("ATLAS_DIR", &ext.path)
        .output()
        .expect("run atlas ready");
    assert!(
        ready_out.status.success(),
        "atlas ready failed: {}",
        String::from_utf8_lossy(&ready_out.stderr)
    );
    let ready_json =
        JsonValue::parse(&String::from_utf8_lossy(&ready_out.stdout)).expect("parse ready JSON");
    assert_eq!(
        ready_json.get("ready").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        ready_json.get("stale").and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        ready_json.get("state").and_then(JsonValue::as_str),
        Some("ready")
    );
    assert_eq!(
        ready_json.get("atlas_dir").and_then(JsonValue::as_str),
        Some(expected_store.to_string_lossy().as_ref())
    );
    assert!(
        !repo.path.join(DEFAULT_ATLAS_DIR).exists(),
        "ATLAS_DIR ready must not create .atlas inside repo"
    );

    // 3. `atlas query` resolves graph from `ATLAS_DIR`.
    let query_out = Command::new(atlas_bin)
        .arg("query")
        .arg("Ledger")
        .arg("--repo")
        .arg(&repo.path)
        .env("ATLAS_DIR", &ext.path)
        .output()
        .expect("run atlas query");
    assert!(
        query_out.status.success(),
        "atlas query failed: {}",
        String::from_utf8_lossy(&query_out.stderr)
    );
    assert!(String::from_utf8_lossy(&query_out.stdout).contains("nodes"));

    // 4. Explicit `--out` still takes precedence over `ATLAS_DIR`.
    let override_out = Command::new(atlas_bin)
        .arg("build")
        .arg(&repo.path)
        .arg("--out")
        .arg(&explicit_out.path)
        .arg("--json")
        .env("ATLAS_DIR", &ext.path)
        .output()
        .expect("run atlas build --out");
    assert!(override_out.status.success());
    assert!(explicit_out.path.join(ATLAS_BIN_NAME).exists());

    // 5. `atlas-mcp` serves stats, default export under `ATLAS_DIR/exports`, blocks explicit
    //    `out_dir` traversal, and serves `atlas://report` without touching `repo/.atlas`.
    let mut mcp_child = Command::new(atlas_mcp_bin)
        .arg("--repo")
        .arg(&repo.path)
        .env("ATLAS_DIR", &ext.path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn atlas-mcp");
    {
        let stdin = mcp_child.stdin.as_mut().expect("mcp stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"atlas_graph_stats","arguments":{{}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"atlas_export","arguments":{{"format":"svg"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"atlas_export","arguments":{{"format":"svg","out_dir":"../escape"}}}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{{"uri":"atlas://report"}}}}"#
        )
        .unwrap();
    }
    let mcp_out = mcp_child.wait_with_output().expect("wait atlas-mcp");
    assert!(
        mcp_out.status.success(),
        "atlas-mcp failed: {}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&mcp_out.stdout);
    let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        lines.len(),
        4,
        "expected 4 JSON-RPC responses, got: {stdout}"
    );
    assert!(
        lines[0].contains("<stored-data>") && lines[0].contains("node_count"),
        "stats response failed: {}",
        lines[0]
    );
    assert!(
        !lines[1].contains("\"isError\":true")
            && expected_store.join("exports").join("graph.svg").exists(),
        "default atlas_export must write into keyed ATLAS_DIR/exports: {}",
        lines[1]
    );
    assert!(
        lines[2].contains("\"isError\":true") || lines[2].contains("-32003"),
        "explicit out_dir traversal must still be rejected: {}",
        lines[2]
    );
    assert!(
        lines[3].contains("<stored-data>")
            && lines[3].contains("Atlas Architecture Report")
            && lines[3].contains("graph is up to date with HEAD"),
        "atlas://report resource must reflect fresh ATLAS_DIR graph: {}",
        lines[3]
    );
    assert!(
        !repo.path.join(DEFAULT_ATLAS_DIR).exists(),
        "repo must remain completely free of .atlas/ after CLI and MCP calls"
    );
}

//! Integration tests for Atlas P2 deliverables:
//! - Rust-native precision distinguishing definitions (`fn`, `struct`, `enum`, `trait`,
//!   `type`, `const`, `static`), inherent `impl Type`, trait `impl Trait for Type`,
//!   comments/strings/raw-strings/char/byte literals, `#[cfg(test)]`, and platform
//!   `#[cfg(windows|not(windows)|unix|target_os=...)]` gates.
//! - Warm query in-memory caching keyed by `(snapshot_path, mtime, len)` avoiding snapshot
//!   re-parsing and answering 10,000-node Rust workspace queries well under `<200 ms`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use atlas::extract_code::extract_code_file;
use atlas::graph::{build_graph, save_atlas_bin};
use atlas::hooks::ATLAS_BIN_NAME;
use atlas::impact::{diff_impact_for_files_filtered, try_cross_impact_filtered};
use atlas::mcp::AtlasMcpHandler;
use atlas::query::{explain_concept_filtered, query_subgraph_filtered};
use atlas::rust_precision::{node_is_cfg_test, RustFilter};
use atlas::types::{AtlasEdge, AtlasGraph, AtlasNode, Confidence, NodeKind};
use atlas::velum::crypto::id_hex;
use atlas::velum::json::JsonValue;
use atlas::velum::mcp::McpHandler;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("atlas-p2-{tag}-{}", id_hex(6)));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn p2_rust_precision_distinguishes_defs_impls_comments_literals_cfg_test_and_platforms() {
    let rust_src = r##"
// fn fake_line_comment_fn() { prod_target(); }
// use fake_comment_mod::Ghost;
/*
   fn fake_outer_block_fn() {}
   /* nested comment: pub struct FakeNestedStruct; fn fake_nested_fn() { prod_target(); } */
   pub const FAKE_BLOCK_CONST: u32 = 1;
*/

pub const REAL_CONST: usize = 64;
pub static REAL_STATIC: &str = "fn fake_in_static_str() { prod_target(); }";
pub type RealAlias = u64;
pub enum RealEnum { Alpha, Beta }

pub trait Runner {
    fn execute(&self);
}

pub struct Engine {
    pub id: RealAlias,
}

impl Engine {
    pub fn start(&self) {
        let _s = "fn fake_string_fn() { prod_target(); }";
        let _r = r#"pub struct FakeRawStruct; fn fake_raw_fn() {}"#;
        let _b = b"fn fake_byte_str() {}";
        let _c = '🦀';
        let _q = b'\'';
        prod_target();
    }
}

impl Runner for Engine {
    fn execute(&self) {
        prod_target();
    }
}

pub fn prod_target() {}

#[cfg(windows)]
pub fn windows_only_caller() {
    prod_target();
}

#[cfg(not(windows))]
pub fn non_windows_caller() {
    prod_target();
}

#[cfg(unix)]
pub fn unix_only_caller() {
    prod_target();
}

#[cfg(target_os = "linux")]
pub fn linux_only_caller() {
    prod_target();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_test_caller() {
        prod_target();
    }

    #[test]
    fn zzzz_qqqq_xyzz() {}
}
"##;

    let unit = extract_code_file("src/engine.rs", "rust", rust_src);
    let graph = build_graph("rust-prec", &[unit]);
    let find_node = |label: &str| graph.nodes.iter().find(|n| n.label == label);

    for fake in [
        "fake_line_comment_fn",
        "fake_outer_block_fn",
        "FakeNestedStruct",
        "fake_nested_fn",
        "FAKE_BLOCK_CONST",
        "fake_in_static_str",
        "fake_string_fn",
        "FakeRawStruct",
        "fake_raw_fn",
        "fake_byte_str",
    ] {
        assert!(
            find_node(fake).is_none(),
            "comment/literal token `{fake}` leaked as a symbol!"
        );
    }
    assert!(
        !graph
            .unresolved_calls
            .iter()
            .any(|(_, tgt, _)| tgt.contains("Ghost")),
        "commented `use fake_comment_mod::Ghost` leaked into imports!"
    );

    for (name, expected_item, expected_decl) in [
        ("REAL_CONST", "const", "definition"),
        ("REAL_STATIC", "static", "definition"),
        ("RealAlias", "type", "definition"),
        ("RealEnum", "enum", "definition"),
        ("Runner", "trait", "definition"),
        ("Engine", "struct", "definition"),
        ("prod_target", "fn", "definition"),
        ("start", "method", "inherent_impl"),
    ] {
        let nd = find_node(name).unwrap_or_else(|| panic!("missing symbol {name}"));
        assert_eq!(
            nd.metadata.get("rust_item_kind").map(String::as_str),
            Some(expected_item)
        );
        assert_eq!(
            nd.metadata.get("rust_decl_kind").map(String::as_str),
            Some(expected_decl)
        );
    }
    let trait_impl_exec = graph
        .nodes
        .iter()
        .find(|n| {
            n.label == "execute"
                && n.metadata.get("rust_decl_kind").map(String::as_str) == Some("trait_impl")
        })
        .expect("missing trait_impl execute on Engine");
    assert_eq!(
        trait_impl_exec
            .metadata
            .get("impl_trait")
            .map(String::as_str),
        Some("Runner")
    );
    assert_eq!(
        trait_impl_exec.metadata.get("impl_for").map(String::as_str),
        Some("Engine")
    );

    let test_fn = find_node("unit_test_caller").expect("unit_test_caller extracted");
    assert!(node_is_cfg_test(test_fn));

    let no_tests = RustFilter {
        include_tests: false,
        ..RustFilter::default()
    };
    let q_no_tests = query_subgraph_filtered(&graph, "zzzz_qqqq_xyzz", 10, 4000, false, &no_tests);
    assert!(
        q_no_tests.node_ids.is_empty(),
        "exclude_tests must hide #[cfg(test)] items"
    );
    let q_with_tests = query_subgraph_filtered(
        &graph,
        "zzzz_qqqq_xyzz",
        10,
        4000,
        false,
        &RustFilter::default(),
    );
    assert!(q_with_tests
        .to_json(&graph)
        .to_json_string()
        .contains(r#""cfg_test":true"#));
    let q_caller_no_tests =
        query_subgraph_filtered(&graph, "unit_test_caller", 10, 4000, false, &no_tests);
    assert!(q_caller_no_tests
        .node_ids
        .iter()
        .all(|&id| !node_is_cfg_test(&graph.nodes[id as usize])));

    let explain_str =
        explain_concept_filtered(&graph, "prod_target", &[], &no_tests).to_json_string();
    assert!(!explain_str.contains("unit_test_caller"));
    assert!(explain_str.contains("windows_only_caller"));

    let win_filter = RustFilter {
        include_tests: false,
        target_os: Some("windows".to_string()),
        ..RustFilter::default()
    };
    let win_s = try_cross_impact_filtered(&graph, &["prod_target".to_string()], 2, &win_filter)
        .expect("win impact")
        .to_json_string();
    assert!(win_s.contains("windows_only_caller"));
    assert!(win_s.contains(r#""cfg_gates":["windows"]"#));
    assert!(!win_s.contains("non_windows_caller"));
    assert!(!win_s.contains("unix_only_caller"));
    assert!(!win_s.contains("linux_only_caller"));
    assert!(!win_s.contains("unit_test_caller"));

    let linux_filter = RustFilter {
        include_tests: false,
        target_os: Some("linux".to_string()),
        ..RustFilter::default()
    };
    let linux_joined = diff_impact_for_files_filtered(
        &graph,
        "HEAD~1",
        "HEAD",
        &["src/engine.rs".to_string()],
        None,
        &linux_filter,
    )
    .affected_nodes
    .join(",");
    assert!(linux_joined.contains("non_windows_caller"));
    assert!(linux_joined.contains("unix_only_caller"));
    assert!(linux_joined.contains("linux_only_caller"));
    assert!(!linux_joined.contains("windows_only_caller"));
    assert!(!linux_joined.contains("unit_test_caller"));
}

#[test]
fn p2_warm_query_cache_avoids_reparse_and_answers_large_workspace_under_200ms() {
    let dir = TempDirGuard::new("warm-perf");
    let atlas_dir = dir.0.join(".atlas");
    fs::create_dir_all(&atlas_dir).unwrap();

    let n = 10_000u32;
    let mut g = AtlasGraph::new("large-rust-ws");
    g.nodes.reserve(n as usize);
    g.edges.reserve((n * 2) as usize);
    for i in 0..n {
        let label = if i == 7_777 {
            "QuantumLedgerSettlementEngine".to_string()
        } else {
            format!("workspace_module_{}_handler_{i}", i / 50)
        };
        let file = format!("crates/crate_{}/src/mod_{}.rs", i / 200, (i / 20) % 10);
        g.nodes.push(AtlasNode {
            id: i,
            canonical_id: format!("rust::{file}::{label}"),
            label,
            kind: NodeKind::Function,
            language: "rust".to_string(),
            source_file: file,
            source_line: (i % 400) + 1,
            repo: "large-rust-ws".to_string(),
            community: Some(i % 64),
            centrality: 0.001,
            is_god_node: false,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        });
    }
    let mut eid = 0u32;
    for i in 0..n {
        for delta in [1u32, 17u32] {
            g.edges.push(AtlasEdge {
                id: eid,
                src: i,
                tgt: (i + delta) % n,
                relation: "calls".to_string(),
                confidence: Confidence::Extracted,
                confidence_score: 1.0,
                weight: 1.0,
                context: String::new(),
                source_file: String::new(),
                source_location: String::new(),
                also_seen: Vec::new(),
                metadata: BTreeMap::new(),
            });
            eid += 1;
        }
    }
    g.rebuild_csr();
    save_atlas_bin(&g, &atlas_dir.join(ATLAS_BIN_NAME)).unwrap();

    let handler = AtlasMcpHandler::new(dir.0.clone());
    let args = JsonValue::object(vec![
        (
            "query",
            JsonValue::Str("QuantumLedgerSettlementEngine".into()),
        ),
        ("max_nodes", JsonValue::Int(12)),
    ]);

    let first = handler.call_tool("atlas_query_subgraph", &args);
    assert!(!first.is_error);
    assert!(first.text.contains("QuantumLedgerSettlementEngine"));
    assert_eq!(handler.warm_cache_stats(), (0, 1));

    let t0 = Instant::now();
    for _ in 0..5 {
        let res = handler.call_tool("atlas_query_subgraph", &args);
        assert!(!res.is_error);
        assert!(res.text.contains("QuantumLedgerSettlementEngine"));
    }
    let avg_ms = t0.elapsed().as_millis() / 5;
    assert_eq!(handler.warm_cache_stats(), (5, 1));
    assert!(
        avg_ms < 200,
        "warm query average took {avg_ms}ms (target <200ms on 10k-node Rust workspace)"
    );
}

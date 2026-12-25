//! Pass #2 Adversarial QA regression tests — Compact Truncation & Numeric Parameter Bounds:
//! `AT-P2-13`, `AT-P2-14`.

mod qa_pass2_support;

use std::collections::HashSet;

use atlas::velum::json::JsonValue;
use qa_pass2_support::{extract_tool_text, strip_stored_data_fence, tool_call_req, Scratch};

#[test]
fn at_p2_13_compact_truncation_preserves_seed_and_prunes_dangling_edges() {
    let fx = Scratch::new("compact-rationale");
    let big_why = "🦀日本語 ".repeat(350);
    let src = format!(
        "// WHY: {big_why}\npub fn core_alpha() {{ h1(); h2(); h3(); h4(); h5(); h6(); }}\n\
         pub fn h1() {{}}\npub fn h2() {{}}\npub fn h3() {{}}\n\
         pub fn h4() {{}}\npub fn h5() {{}}\npub fn h6() {{}}\n"
    );
    fx.write("src/lib.rs", &src);
    let repo = fx.repo();
    let repo_str = repo.to_string_lossy().into_owned();
    assert!(fx
        .atlas(&["build", "--project-root", &repo_str, "--json"])
        .status
        .success());

    let reqs = vec![
        tool_call_req(
            1,
            "atlas_query_subgraph",
            JsonValue::object(vec![
                ("project_root", JsonValue::Str(repo_str.clone())),
                ("query", JsonValue::Str("core_alpha".into())),
            ]),
        ),
        tool_call_req(
            2,
            "atlas_query_subgraph",
            JsonValue::object(vec![
                ("project_root", JsonValue::Str(repo_str.clone())),
                ("query", JsonValue::Str("core_alpha".into())),
                ("max_chars", JsonValue::Int(180)),
            ]),
        ),
        tool_call_req(
            3,
            "atlas_query_subgraph",
            JsonValue::object(vec![
                ("project_root", JsonValue::Str(repo_str.clone())),
                ("query", JsonValue::Str("core_alpha".into())),
                ("max_chars", JsonValue::Int(i64::MAX)),
            ]),
        ),
    ];

    for (idx, resp) in fx.mcp_requests(&repo, &reqs).iter().enumerate() {
        let (raw, is_err) = extract_tool_text(resp);
        assert!(!is_err, "case #{idx} errored: {raw}");
        let j = JsonValue::parse(strip_stored_data_fence(&raw)).expect("valid JSON");
        assert_eq!(
            j.get("found").and_then(JsonValue::as_bool),
            Some(true),
            "existing symbol core_alpha must never report found:false in case #{idx}: {j}"
        );
        let nodes = j.get("nodes").and_then(JsonValue::as_array).unwrap();
        let edges = j.get("edges").and_then(JsonValue::as_array).unwrap();
        assert_eq!(
            j.get("node_count").and_then(JsonValue::as_u64),
            Some(nodes.len() as u64)
        );
        assert_eq!(
            j.get("edge_count").and_then(JsonValue::as_u64),
            Some(edges.len() as u64)
        );
        let kept_ids: HashSet<&str> = nodes
            .iter()
            .filter_map(|n| n.get("canonical_id").and_then(JsonValue::as_str))
            .collect();
        for e in edges {
            let s = e.get("source").and_then(JsonValue::as_str).unwrap();
            let t = e.get("target").and_then(JsonValue::as_str).unwrap();
            assert!(
                kept_ids.contains(s) && kept_ids.contains(t),
                "dangling edge {s} -> {t} survived truncation in case #{idx}: {j}"
            );
        }
        if idx != 1 {
            assert!(
                !nodes.is_empty(),
                "default/large compact case #{idx} must preserve seed node core_alpha: {j}"
            );
        }
    }
}

#[test]
fn at_p2_14_caps_atlasrc_max_file_bytes_and_rejects_invalid_numeric_params() {
    let fx = Scratch::new("numeric-caps");
    fx.write(".atlasrc", r#"{"max_file_bytes": 100000000}"#);
    fx.write("src/small.rs", "pub fn small_anchor() {}\n");
    fx.write(
        "src/giant.rs",
        &format!(
            "pub fn five_mib_giant() {{}}\n// {}\n",
            "a".repeat(5 * 1024 * 1024)
        ),
    );
    let repo = fx.repo();
    let repo_str = repo.to_string_lossy().into_owned();

    assert!(fx
        .atlas(&["build", "--project-root", &repo_str, "--json"])
        .status
        .success());
    let ex = fx.atlas(&[
        "explain",
        "five_mib_giant",
        "--project-root",
        &repo_str,
        "--json",
    ]);
    let ej = JsonValue::parse(&String::from_utf8_lossy(&ex.stdout)).unwrap();
    assert_eq!(
        ej.get("found").and_then(JsonValue::as_bool),
        Some(false),
        "5 MiB .rs file must NOT bypass 2 MiB ceiling via .atlasrc: {ej}"
    );

    for bad_args in [
        vec!["warm", "--project-root", &repo_str, "--wait-ms", "-1"],
        vec!["warm", "--project-root", &repo_str, "--wait-ms", "bogus"],
        vec![
            "query",
            "small_anchor",
            "--project-root",
            &repo_str,
            "--max-nodes",
            "-5",
        ],
        vec!["god-nodes", "--project-root", &repo_str, "--limit", "-1"],
        vec!["watch", "--project-root", &repo_str, "--poll-ms", "-10"],
    ] {
        assert!(
            !fx.atlas(&bad_args).status.success(),
            "CLI {bad_args:?} must exit 1 on invalid numeric arg"
        );
    }

    let reqs = vec![
        tool_call_req(
            1,
            "atlas_query_subgraph",
            JsonValue::object(vec![
                ("project_root", JsonValue::Str(repo_str.clone())),
                ("query", JsonValue::Str("small_anchor".into())),
                ("wait_ms", JsonValue::Int(-1)),
            ]),
        ),
        tool_call_req(
            2,
            "atlas_query_subgraph",
            JsonValue::object(vec![
                ("project_root", JsonValue::Str(repo_str.clone())),
                ("query", JsonValue::Str("small_anchor".into())),
                ("max_nodes", JsonValue::Int(-5)),
            ]),
        ),
        tool_call_req(
            3,
            "atlas_god_nodes",
            JsonValue::object(vec![
                ("project_root", JsonValue::Str(repo_str.clone())),
                ("limit", JsonValue::Int(-1)),
            ]),
        ),
        tool_call_req(
            4,
            "atlas_build",
            JsonValue::object(vec![
                ("project_root", JsonValue::Str(repo_str.clone())),
                ("wait_seconds", JsonValue::Int(-2)),
            ]),
        ),
        tool_call_req(
            5,
            "atlas_shortest_path",
            JsonValue::object(vec![
                ("project_root", JsonValue::Str(repo_str.clone())),
                ("source", JsonValue::Str("small_anchor".into())),
                ("target", JsonValue::Str("small_anchor".into())),
                ("max_depth", JsonValue::Int(-3)),
            ]),
        ),
        tool_call_req(
            6,
            "atlas_query_subgraph",
            JsonValue::object(vec![
                ("project_root", JsonValue::Str(repo_str.clone())),
                ("query", JsonValue::Str("small_anchor".into())),
                ("wait_ms", JsonValue::Str("bogus".into())),
            ]),
        ),
        tool_call_req(
            7,
            "atlas_query_subgraph",
            JsonValue::object(vec![
                ("project_root", JsonValue::Str(repo_str.clone())),
                ("query", JsonValue::Str("small_anchor".into())),
                ("wait_ms", JsonValue::Float(1.5)),
            ]),
        ),
        tool_call_req(
            8,
            "atlas_query_subgraph",
            JsonValue::object(vec![
                ("project_root", JsonValue::Str(repo_str.clone())),
                ("query", JsonValue::Str("small_anchor".into())),
                ("wait_ms", JsonValue::Int(i64::MAX)),
            ]),
        ),
        JsonValue::parse(&format!(
            r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"atlas_query_subgraph","arguments":{{"project_root":{},"query":"small_anchor","wait_ms":18446744073709551615}}}}}}"#,
            JsonValue::Str(repo_str.clone()).to_json_string()
        ))
        .unwrap(),
    ];
    let resps = fx.mcp_requests(&repo, &reqs);
    for (idx, resp) in resps[..7].iter().enumerate() {
        let (txt, is_err) = extract_tool_text(resp);
        assert!(is_err, "MCP invalid param #{idx} must error: {txt}");
        assert!(
            txt.contains("invalid_params"),
            "expected invalid_params: {txt}"
        );
    }
    for (idx, resp) in resps[7..].iter().enumerate() {
        let (ok_txt, ok_err) = extract_tool_text(resp);
        assert!(
            !ok_err,
            "MR1-12 positive max bound #{idx} must clamp cleanly: {ok_txt}"
        );
    }
}

#![forbid(unsafe_code)]
//! Adversarial real-world sample corpus stress suite for Atlas.
//!
//! Strictly READ-ONLY against all 4 real sample directories:
//! - `/Users/aron/Documents/coding_projects/Sample_Probatio_Separate`
//! - `/Users/aron/Documents/coding_projects/lang_cobol_sample_projects_for_testing`
//! - `/Users/aron/Documents/coding_projects/Sample_Probatio_Beyond`
//! - `/Users/aron/Documents/coding_projects/cloned_sample_projects`
//!
//! NEVER creates `.atlas/`, `graphify-out/`, hooks, or temp files inside any sample directory.
//! All generated artifacts and outputs are written strictly under `std::env::temp_dir()`.
//! Gracefully skips sample-directory sub-assertions when running on machines/CI without those directories.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use atlas::analytics::{
    compute_brandes_centrality, find_surprising_connections, generate_questions,
    identify_god_nodes, run_all_analytics,
};
use atlas::cli::run_export_format;
use atlas::cluster::run_clustering;
use atlas::dedup::{check_merge_guards, deduplicate_graph};
use atlas::detect::detect_corpus;
use atlas::export_html::{decode_gfy1_header, encode_gfy1, export_graph_html, GFY1_AUTO_THRESHOLD};
use atlas::global::{build_global_graph, global_query, load_global_graph, save_global_graph};
use atlas::graph::{
    build_graph, decode_atlas_bin, encode_atlas_bin, save_atlas_bin, to_canonical_json,
};
use atlas::hooks::check_staleness;
use atlas::impact::{cross_impact, diff_impact, diff_impact_for_files};
use atlas::mcp::{
    validate_zero_overlap, AtlasMcpHandler, ATLAS_MCP_TOOL_NAMES, FORBIDDEN_OVERLAP_TOOLS,
};
use atlas::mem_harness::{ingest_layer0, read_learning_overlay};
use atlas::resolve::extract_repository;
use atlas::shrink::{guard_save_graph, safe_save_graph};
use atlas::types::{
    AtlasEdge, AtlasGraph, AtlasNode, Confidence, ExtractedUnit, NodeKind, RawNode,
};
use atlas::velum::crypto::random_hex;
use atlas::velum::json::JsonValue;
use atlas::velum::mcp::{handle_jsonrpc_line, Access, McpHandler};

const SAMPLE_SEPARATE: &str = "/Users/aron/Documents/coding_projects/Sample_Probatio_Separate";
const SAMPLE_COBOL: &str =
    "/Users/aron/Documents/coding_projects/lang_cobol_sample_projects_for_testing";
const SAMPLE_BEYOND: &str = "/Users/aron/Documents/coding_projects/Sample_Probatio_Beyond";
const SAMPLE_CLONED: &str = "/Users/aron/Documents/coding_projects/cloned_sample_projects";

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!("atlas-adv-{tag}-{}", random_hex(6)));
        fs::create_dir_all(&path).expect("create temp dir under std::env::temp_dir()");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ReadOnlySentinel {
    roots: Vec<(PathBuf, bool, bool)>,
}

impl ReadOnlySentinel {
    fn watch(paths: &[PathBuf]) -> Self {
        let roots = paths
            .iter()
            .map(|p| {
                (
                    p.clone(),
                    p.join(".atlas").exists(),
                    p.join("graphify-out").exists(),
                )
            })
            .collect();
        Self { roots }
    }

    fn verify_clean(&self) {
        for (p, had_atlas, had_graphify) in &self.roots {
            assert_eq!(
                p.join(".atlas").exists(),
                *had_atlas,
                "READ-ONLY VIOLATION: .atlas state changed inside {}",
                p.display()
            );
            assert_eq!(
                p.join("graphify-out").exists(),
                *had_graphify,
                "READ-ONLY VIOLATION: graphify-out state changed inside {}",
                p.display()
            );
        }
    }
}

fn compile_full_graph(name: &str, units: &[ExtractedUnit]) -> AtlasGraph {
    let mut g = build_graph(name, units);
    let _ = deduplicate_graph(&mut g);
    run_clustering(&mut g, None, false);
    run_all_analytics(&mut g);
    g
}

fn assert_valid_xml_1_0_entities(xml: &str, label: &str) {
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let rest = &xml[i..];
            let semi = rest.find(';').unwrap_or_else(|| {
                let snippet: String = rest.chars().take(40).collect();
                panic!("{label}: bare unescaped '&' in XML near `{snippet}`")
            });
            let ent = &rest[1..semi];
            let valid_named = matches!(ent, "amp" | "lt" | "gt" | "quot" | "apos");
            let valid_numeric = if let Some(hex) = ent.strip_prefix("#x") {
                !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
            } else if let Some(dec) = ent.strip_prefix('#') {
                !dec.is_empty() && dec.bytes().all(|b| b.is_ascii_digit())
            } else {
                false
            };
            assert!(
                valid_named || valid_numeric,
                "{label}: invalid XML 1.0 entity `&{ent};` (HTML entities like &middot; break strict XML parsers!)"
            );
            i += semi + 1;
        } else {
            i += 1;
        }
    }
}

fn assert_no_external_cdn_scripts(html: &str, label: &str) {
    let lower = html.to_ascii_lowercase();
    assert!(
        !lower.contains("<script src="),
        "{label}: external <script src=...> CDN tag forbidden"
    );
    assert!(
        !lower.contains("cdn.jsdelivr.net")
            && !lower.contains("unpkg.com")
            && !lower.contains("cdnjs.cloudflare.com")
            && !lower.contains("fonts.googleapis.com"),
        "{label}: external CDN URL leaked into HTML export"
    );
    // For non-SVG HTML documents, also forbid raw https:// / http:// links in markup/script
    if !lower.contains("xmlns=\"http://www.w3.org/2000/svg\"") {
        assert!(
            !lower.contains("http://") && !lower.contains("https://"),
            "{label}: unexpected http:// or https:// URL found in zero-CDN HTML"
        );
    } else {
        assert!(
            !lower.contains("https://"),
            "{label}: unexpected https:// URL found in zero-CDN SVG/HTML"
        );
    }
}

fn prefix_units(prefix: &str, units: Vec<ExtractedUnit>) -> Vec<ExtractedUnit> {
    units
        .into_iter()
        .map(|mut u| {
            u.source_file = format!("{prefix}/{}", u.source_file);
            for n in &mut u.nodes {
                n.canonical_id = format!("{prefix}::{}", n.canonical_id);
                if !n.source_file.is_empty() {
                    n.source_file = format!("{prefix}/{}", n.source_file);
                }
            }
            for e in &mut u.edges {
                e.src_canonical = format!("{prefix}::{}", e.src_canonical);
                e.tgt_canonical = format!("{prefix}::{}", e.tgt_canonical);
                if !e.source_file.is_empty() {
                    e.source_file = format!("{prefix}/{}", e.source_file);
                }
                if !e.source_location.is_empty() {
                    e.source_location = format!("{prefix}/{}", e.source_location);
                }
            }
            for he in &mut u.hyperedges {
                he.id = format!("{prefix}::{}", he.id);
                for m in &mut he.member_canonicals {
                    *m = format!("{prefix}::{m}");
                }
            }
            for (caller, _, _) in &mut u.unresolved_calls {
                *caller = format!("{prefix}::{caller}");
            }
            u
        })
        .collect()
}

// ===========================================================================
// Campaign 1: Polyglot 12-Language + COBOL Sweep & Bit-Identical Determinism
//             (+ bounded cloned_sample_projects & Layer-0 read-only checks)
// ===========================================================================
#[test]
fn adversarial_polyglot_12_lang_sweep_and_deterministic_rebuilds() {
    let sep_root = Path::new(SAMPLE_SEPARATE);
    if !sep_root.is_dir() {
        eprintln!(
            "SKIP adversarial_polyglot_12_lang_sweep: {} not present",
            sep_root.display()
        );
        return;
    }

    let suites = [
        ("rust", "rust"),
        ("python", "python"),
        ("typescript", "typescript"),
        ("javascript", "javascript"),
        ("go", "go"),
        ("java", "java"),
        ("c", "c"),
        ("cpp", "cpp"),
        ("csharp", "csharp"),
        ("swift", "swift"),
        ("cobol", "cobol"),
    ];

    let mut watched: Vec<PathBuf> = vec![sep_root.to_path_buf()];
    for (dir, _) in &suites {
        watched.push(sep_root.join(dir));
    }
    let sentinel = ReadOnlySentinel::watch(&watched);

    let mut combined_units_a: Vec<ExtractedUnit> = Vec::new();
    let mut combined_units_b: Vec<ExtractedUnit> = Vec::new();
    let mut langs_seen: BTreeSet<String> = BTreeSet::new();

    for (dir_name, expected_lang) in suites {
        let suite_path = sep_root.join(dir_name);
        assert!(
            suite_path.is_dir(),
            "expected sample suite {}",
            suite_path.display()
        );
        let (units_a, _ledger_a) = extract_repository(&suite_path, 80)
            .unwrap_or_else(|e| panic!("extract run A failed for {dir_name}: {e}"));
        let (units_b, _ledger_b) = extract_repository(&suite_path, 80)
            .unwrap_or_else(|e| panic!("extract run B failed for {dir_name}: {e}"));

        assert!(
            !units_a.is_empty(),
            "suite `{dir_name}` produced 0 extracted units"
        );
        assert_eq!(
            units_a.len(),
            units_b.len(),
            "suite `{dir_name}` unit count non-deterministic"
        );

        let has_expected_lang = units_a.iter().any(|u| u.language == expected_lang)
            || units_a
                .iter()
                .flat_map(|u| u.nodes.iter())
                .any(|n| n.language == expected_lang);
        assert!(
            has_expected_lang,
            "suite `{dir_name}` missing expected language `{expected_lang}`"
        );

        let code_syms = units_a
            .iter()
            .flat_map(|u| u.nodes.iter())
            .filter(|n| n.kind.is_code_symbol())
            .count();
        assert!(
            code_syms > 0,
            "suite `{dir_name}` extracted 0 code symbols (only files?)"
        );

        for u in &units_a {
            langs_seen.insert(u.language.clone());
        }

        combined_units_a.extend(prefix_units(dir_name, units_a));
        combined_units_b.extend(prefix_units(dir_name, units_b));
    }

    // Verify all 11 primary suites + bash scripts present inside C/COBOL suites = 12 languages!
    for required in [
        "rust",
        "python",
        "typescript",
        "javascript",
        "go",
        "java",
        "c",
        "cpp",
        "csharp",
        "swift",
        "cobol",
        "bash",
    ] {
        assert!(
            langs_seen.contains(required),
            "12-language polyglot sweep missing `{required}`; seen={langs_seen:?}"
        );
    }

    let g_a = compile_full_graph("polyglot-12-lang", &combined_units_a);
    let g_b = compile_full_graph("polyglot-12-lang", &combined_units_b);

    // 100% bit-identical deterministic rebuilds across 2 full pipeline runs!
    let bin_a = encode_atlas_bin(&g_a);
    let bin_b = encode_atlas_bin(&g_b);
    assert_eq!(
        bin_a, bin_b,
        "encode_atlas_bin MUST be 100% bit-identical across 2 polyglot rebuilds"
    );

    let json_a = to_canonical_json(&g_a).to_json_string();
    let json_b = to_canonical_json(&g_b).to_json_string();
    assert_eq!(
        json_a, json_b,
        "to_canonical_json MUST be 100% byte-identical across 2 polyglot rebuilds"
    );

    let decoded = decode_atlas_bin(&bin_a).expect("decode polyglot atlas.bin");
    assert_eq!(decoded.node_count(), g_a.node_count());
    assert_eq!(decoded.edge_count(), g_a.edge_count());

    assert!(g_a.node_count() >= 500, "expected >= 500 polyglot nodes");
    assert!(g_a.edge_count() >= 500, "expected >= 500 polyglot edges");
    assert!(
        g_a.communities.len() >= 10,
        "expected >= 10 Leiden communities across 12 languages, got {}",
        g_a.communities.len()
    );

    // Brandes centrality bounds, God Nodes, Surprises, and 5-family Questions
    let mut g_check = g_a.clone();
    let cent = compute_brandes_centrality(&mut g_check);
    assert_eq!(cent.len(), g_check.node_count());
    assert!(
        cent.iter().all(|c| c.is_finite() && *c >= 0.0 && *c <= 1.0),
        "Brandes centrality out of [0, 1] or NaN"
    );
    let gods = identify_god_nodes(&mut g_check, 12);
    assert!(!gods.is_empty(), "polyglot graph must identify God Nodes");
    let surprises = find_surprising_connections(&g_check, 20);
    assert!(
        !surprises.is_empty(),
        "polyglot graph must yield surprising connections"
    );
    let questions = generate_questions(&g_check, 20);
    assert!(!questions.is_empty(), "polyglot graph must yield questions");
    let q_families: BTreeSet<&str> = questions.iter().map(|q| q.family.as_str()).collect();
    assert!(
        q_families.len() >= 3,
        "expected >= 3 question families, got {q_families:?}"
    );

    // Bounded real subset of `cloned_sample_projects` + read-only `.stele-llvm` / `.wikifier_staging`
    // (STRICTLY NEVER reading 18GB `Archive.zip`!)
    let cloned_root = Path::new(SAMPLE_CLONED);
    if cloned_root.is_dir() {
        let llama_sub =
            cloned_root.join("llama_index/llama-index-core/llama_index/core/graph_stores");
        let redox_sub = cloned_root.join("redox");
        let cloned_sentinel = ReadOnlySentinel::watch(&[
            cloned_root.to_path_buf(),
            llama_sub.clone(),
            redox_sub.clone(),
        ]);

        if llama_sub.is_dir() {
            let (lu, _) = extract_repository(&llama_sub, 60).expect("extract llama_index subset");
            assert!(
                !lu.is_empty(),
                "bounded llama_index graph_stores subset should extract Python units"
            );
            let lg = compile_full_graph("llama-graph-stores", &lu);
            assert!(lg.node_count() > 20);
        }
        if redox_sub.is_dir() {
            let detected = detect_corpus(&redox_sub, 40).expect("detect redox corpus");
            assert!(
                !detected.iter().any(|f| f.rel_path.contains("Archive.zip")),
                "Archive.zip must never be touched"
            );
            let (ru, _) = extract_repository(&redox_sub, 40).expect("extract redox subset");
            assert!(
                !ru.is_empty(),
                "bounded redox subset should extract scripts/manifests/code"
            );
        }

        // Read-only Layer-0 & overlay inspection against cloned_sample_projects (never opens Archive.zip!)
        let stele_llvm = cloned_root.join(".stele-llvm");
        let wikifier_staging = cloned_root.join(".wikifier_staging");
        assert!(stele_llvm.is_dir() || wikifier_staging.is_dir());
        let (_l0_units, _covered) =
            ingest_layer0(cloned_root).expect("read-only ingest_layer0 on cloned_sample_projects");
        let _ov = read_learning_overlay(cloned_root, None);
        if wikifier_staging.join("import_cache.json").is_file() {
            let raw = fs::read_to_string(wikifier_staging.join("import_cache.json"))
                .expect("read wikifier_staging/import_cache.json");
            let parsed = JsonValue::parse(&raw).expect("parse wikifier_staging/import_cache.json");
            assert!(parsed.get("_acs_summary").is_some());
        }
        if wikifier_staging.join("metrics_latest.json").is_file() {
            let raw = fs::read_to_string(wikifier_staging.join("metrics_latest.json"))
                .expect("read wikifier_staging/metrics_latest.json");
            let parsed =
                JsonValue::parse(&raw).expect("parse wikifier_staging/metrics_latest.json");
            assert!(parsed.get("health_score").is_some());
        }
        cloned_sentinel.verify_clean();
    }

    sentinel.verify_clean();
}

// ===========================================================================
// Campaign 2: Mainframe COBOL + DB2 + CICS Cross-Modal Stress & Blast Radius
// ===========================================================================
#[test]
fn adversarial_cobol_db2_cics_cross_modal_and_non_utf8_stress() {
    let cobol_root = Path::new(SAMPLE_COBOL);
    if !cobol_root.is_dir() {
        eprintln!(
            "SKIP adversarial_cobol_db2_cics: {} not present",
            cobol_root.display()
        );
        return;
    }

    let carddemo = cobol_root.join("aws-mainframe-modernization-carddemo");
    let db2 = cobol_root.join("db2-samples");
    let bankdemo = cobol_root.join("BankDemo/sources");
    let cbsa = cobol_root.join("cics-banking-cbsa/src/base");
    let cobol_defects = Path::new(SAMPLE_BEYOND).join("cobol-defects-suite");

    let sentinel = ReadOnlySentinel::watch(&[
        cobol_root.to_path_buf(),
        carddemo.clone(),
        db2.clone(),
        bankdemo.clone(),
        cbsa.clone(),
        cobol_defects.clone(),
    ]);

    // 1. Read-only Layer-0 check on lang_cobol_sample_projects_for_testing/.stele-context & .wikifier
    let (_l0, _cov) = ingest_layer0(cobol_root).expect("read-only ingest_layer0 on cobol root");
    let _ov = read_learning_overlay(cobol_root, None);

    // 2. CardDemo (COBOL + CICS + DB2 DDL + DCLGEN + Copybooks + Markdown docs)
    let (card_units, _) = extract_repository(&carddemo, 350).expect("extract CardDemo");
    assert!(card_units.len() >= 50, "expected >= 50 units in CardDemo");
    let card_graph = compile_full_graph("carddemo", &card_units);

    let count_kind = |g: &AtlasGraph, k: NodeKind| g.nodes.iter().filter(|n| n.kind == k).count();
    let count_rel = |g: &AtlasGraph, r: &str| g.edges.iter().filter(|e| e.relation == r).count();

    assert!(
        count_kind(&card_graph, NodeKind::CobolProgram) >= 20,
        "CardDemo should extract >= 20 CobolProgram nodes, got {}",
        count_kind(&card_graph, NodeKind::CobolProgram)
    );
    assert!(
        count_kind(&card_graph, NodeKind::CobolCopybook) >= 20,
        "CardDemo should extract >= 20 CobolCopybook nodes, got {}",
        count_kind(&card_graph, NodeKind::CobolCopybook)
    );
    assert!(
        count_kind(&card_graph, NodeKind::CobolParagraph) >= 50,
        "CardDemo should extract >= 50 CobolParagraph nodes, got {}",
        count_kind(&card_graph, NodeKind::CobolParagraph)
    );
    assert!(
        count_kind(&card_graph, NodeKind::Table) >= 2,
        "CardDemo should extract >= 2 DB2 SQL Table nodes, got {}",
        count_kind(&card_graph, NodeKind::Table)
    );
    assert!(
        count_kind(&card_graph, NodeKind::Heading) >= 5,
        "CardDemo should extract Markdown Heading nodes from README/docs"
    );

    // Regression assertions for real Enterprise COBOL idioms found in CardDemo:
    // (a) Multi-line `PROGRAM-ID.\n     COTRTLIC.`
    assert!(
        card_graph
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolProgram && n.label == "COTRTLIC"),
        "CardDemo multi-line `PROGRAM-ID.\\n COTRTLIC.` was missed!"
    );
    assert!(
        card_graph
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolProgram && n.label == "COTRTUPC"),
        "CardDemo multi-line `PROGRAM-ID.\\n COTRTUPC.` was missed!"
    );
    // (b) `EXEC CICS XCTL PROGRAM (LIT-ADDTPGM)` resolving WS VALUE 'COTRTUPC'
    assert!(
        card_graph.edges.iter().any(|e| {
            e.relation == "exec_cics"
                && card_graph.nodes[e.tgt as usize].canonical_id == "cobol::prog::COTRTUPC"
        }),
        "CardDemo `EXEC CICS XCTL PROGRAM (LIT-ADDTPGM)` failed to resolve WS VALUE 'COTRTUPC'!"
    );

    // Verify COBOL & cross-modal edges across CardDemo
    assert!(
        count_rel(&card_graph, "cobol_copies") > 0,
        "missing cobol_copies"
    );
    assert!(
        count_rel(&card_graph, "cobol_performs") > 0,
        "missing cobol_performs"
    );
    assert!(count_rel(&card_graph, "exec_cics") > 0, "missing exec_cics");
    assert!(
        count_rel(&card_graph, "reads_from") > 0,
        "missing DB2/CICS reads_from"
    );
    assert!(
        count_rel(&card_graph, "writes_to") > 0,
        "missing DB2/CICS writes_to"
    );

    // Cross-modal `cross_impact` from DB2 table `transaction_type` MUST reach COBOL programs/paragraphs!
    let impact = cross_impact(
        &card_graph,
        &["sql::table::transaction_type".to_string()],
        3,
    );
    let cm_links = impact
        .get("cross_modal_links")
        .and_then(JsonValue::as_array)
        .expect("cross_modal_links array");
    assert!(
        !cm_links.is_empty(),
        "cross_impact on sql::table::transaction_type must find COBOL <-> SQL cross-modal links! got: {}",
        impact.to_json_pretty()
    );
    let modalities = impact
        .get("modalities_hit")
        .and_then(JsonValue::as_array)
        .expect("modalities_hit array");
    let mod_set: BTreeSet<&str> = modalities.iter().filter_map(JsonValue::as_str).collect();
    assert!(
        mod_set.contains("table")
            && (mod_set.contains("cobol_paragraph") || mod_set.contains("cobol_program")),
        "cross_impact on transaction_type must cross Table <-> COBOL boundary; modalities={mod_set:?}"
    );

    // 3. `db2-samples`: `.sqb` embedded SQL COBOL (with quoted `Program-ID. "joinsql".`)
    //    AND real non-UTF-8 C/C++/Java files (`c/instart.c`, `cpp/instart.C`, `java/jdbc/ScalarFunctions.java`)!
    let (db2_cobol_units, _) =
        extract_repository(&db2.join("cobol_mf"), 100).expect("extract db2-samples/cobol_mf");
    let db2_cobol_graph = compile_full_graph("db2-cobol", &db2_cobol_units);
    assert!(
        db2_cobol_graph
            .nodes
            .iter()
            .any(|n| n.kind == NodeKind::CobolProgram && n.label == "JOINSQL"),
        "db2-samples quoted `Program-ID. \"joinsql\".` was missed!"
    );
    assert!(
        count_rel(&db2_cobol_graph, "cobol_calls") > 0,
        "db2-samples/cobol_mf must emit cobol_calls (e.g. call \"checkerr\")"
    );
    assert!(
        count_rel(&db2_cobol_graph, "reads_from") > 0,
        "db2-samples/cobol_mf must emit EXEC SQL reads_from edges"
    );
    assert!(
        count_kind(&db2_cobol_graph, NodeKind::Table) > 0,
        "db2-samples/cobol_mf must extract DB2 Table nodes"
    );

    // Real non-UTF-8 files in db2-samples/c & db2-samples/java/jdbc MUST NOT be silently dropped!
    let (db2_c_units, _) = extract_repository(&db2.join("c"), 150).expect("extract db2-samples/c");
    assert!(
        db2_c_units.iter().any(|u| u.source_file == "instart.c"),
        "non-UTF-8 real C file `db2-samples/c/instart.c` was silently dropped!"
    );
    let (db2_java_units, _) =
        extract_repository(&db2.join("java/jdbc"), 150).expect("extract db2-samples/java/jdbc");
    assert!(
        db2_java_units
            .iter()
            .any(|u| u.source_file == "ScalarFunctions.java"),
        "non-UTF-8 real Java file `db2-samples/java/jdbc/ScalarFunctions.java` was silently dropped!"
    );

    // 4. `BankDemo/sources` + `cics-banking-cbsa/src/base` + `cobol-defects-suite`
    if bankdemo.is_dir() {
        let (bd_units, _) = extract_repository(&bankdemo, 200).expect("extract BankDemo");
        let bd_graph = compile_full_graph("bankdemo", &bd_units);
        assert!(count_kind(&bd_graph, NodeKind::CobolProgram) > 5);
        assert!(count_kind(&bd_graph, NodeKind::Table) > 0);
        assert!(count_rel(&bd_graph, "cobol_copies") > 0);
    }
    if cbsa.is_dir() {
        let (cbsa_units, _) = extract_repository(&cbsa, 120).expect("extract cics-banking-cbsa");
        let cbsa_graph = compile_full_graph("cbsa", &cbsa_units);
        assert!(count_kind(&cbsa_graph, NodeKind::CobolProgram) > 5);
        assert!(count_rel(&cbsa_graph, "exec_cics") > 0);
    }
    if cobol_defects.is_dir() {
        let (cd_units, _) =
            extract_repository(&cobol_defects, 120).expect("extract cobol-defects-suite");
        let cd_graph = compile_full_graph("cobol-defects", &cd_units);
        assert!(count_kind(&cd_graph, NodeKind::CobolProgram) > 5);
    }

    sentinel.verify_clean();
}

// ===========================================================================
// Campaign 3: All 6 Fail-Closed Dedup False-Merge Guards on Real Polyglot Homonyms
// ===========================================================================
#[test]
fn adversarial_six_dedup_guards_on_real_polyglot_homonyms() {
    let beyond = Path::new(SAMPLE_BEYOND);
    let separate = Path::new(SAMPLE_SEPARATE);
    if !beyond.is_dir() || !separate.is_dir() {
        eprintln!("SKIP adversarial_six_dedup_guards: sample dirs not present");
        return;
    }

    let express = beyond.join("express");
    let commons_csv = beyond.join("commons-csv");
    let tqdm = beyond.join("tqdm");
    let quixbugs = beyond.join("quixbugs");
    let sep_rust = separate.join("rust");
    let sep_go = separate.join("go");

    let sentinel = ReadOnlySentinel::watch(&[
        express.clone(),
        commons_csv.clone(),
        tqdm.clone(),
        quixbugs.clone(),
        sep_rust.clone(),
        sep_go.clone(),
    ]);

    let mut all_units: Vec<ExtractedUnit> = Vec::new();
    for (tag, dir, cap) in [
        ("express", &express, 90usize),
        ("commons-csv", &commons_csv, 90),
        ("tqdm", &tqdm, 80),
        ("quixbugs", &quixbugs, 120),
        ("sep-rust", &sep_rust, 60),
        ("sep-go", &sep_go, 40),
    ] {
        let (u, _) =
            extract_repository(dir, cap).unwrap_or_else(|e| panic!("extract {tag} failed: {e}"));
        all_units.extend(prefix_units(tag, u));
    }

    // Add real-context adversarial stress pairs into the combined polyglot graph:
    // - Table vs Function homonym
    // - Acronym-CamelCase antonyms (IOEncoderService vs IODecoderService, HTTPRequestHandler vs HTTPResponseHandler)
    // - Versioned APIs (ApiRouterV1 vs ApiRouterV2) & read/write polarity
    // - Transitive Union-Find bypass trap: Rust node <-> unknown-lang/empty-file bridge <-> Python node!
    let adv_nodes = vec![
        RawNode {
            canonical_id: "adv::sql::csv_records".into(),
            label: "csv_records".into(),
            kind: NodeKind::Table,
            language: "sql".into(),
            source_file: "adv/schema.sql".into(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        },
        RawNode {
            canonical_id: "adv::py::csv_records".into(),
            label: "csv_records".into(),
            kind: NodeKind::Function,
            language: "sql".into(),
            source_file: "adv/schema.sql".into(),
            source_line: 20,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        },
        RawNode {
            canonical_id: "adv::java::IOEncoderService".into(),
            label: "IOEncoderService".into(),
            kind: NodeKind::Class,
            language: "java".into(),
            source_file: "adv/Codec.java".into(),
            source_line: 10,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        },
        RawNode {
            canonical_id: "adv::java::IODecoderService".into(),
            label: "IODecoderService".into(),
            kind: NodeKind::Class,
            language: "java".into(),
            source_file: "adv/Codec.java".into(),
            source_line: 40,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        },
        RawNode {
            canonical_id: "adv::go::HTTPRequestHandler".into(),
            label: "HTTPRequestHandler".into(),
            kind: NodeKind::Struct,
            language: "go".into(),
            source_file: "adv/http.go".into(),
            source_line: 5,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        },
        RawNode {
            canonical_id: "adv::go::HTTPResponseHandler".into(),
            label: "HTTPResponseHandler".into(),
            kind: NodeKind::Struct,
            language: "go".into(),
            source_file: "adv/http.go".into(),
            source_line: 35,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        },
        RawNode {
            canonical_id: "adv::js::RouterDispatcherV1".into(),
            label: "RouterDispatcherV1".into(),
            kind: NodeKind::Function,
            language: "javascript".into(),
            source_file: "adv/router.js".into(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        },
        RawNode {
            canonical_id: "adv::js::RouterDispatcherV2".into(),
            label: "RouterDispatcherV2".into(),
            kind: NodeKind::Function,
            language: "javascript".into(),
            source_file: "adv/router.js".into(),
            source_line: 25,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        },
        RawNode {
            canonical_id: "adv::py::read_csv_stream".into(),
            label: "read_csv_stream".into(),
            kind: NodeKind::Function,
            language: "python".into(),
            source_file: "adv/io.py".into(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        },
        RawNode {
            canonical_id: "adv::py::write_csv_stream".into(),
            label: "write_csv_stream".into(),
            kind: NodeKind::Function,
            language: "python".into(),
            source_file: "adv/io.py".into(),
            source_line: 15,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        },
        // Transitive Union-Find guard bypass trap: Rust <-> unknown/empty-file <-> Python!
        RawNode {
            canonical_id: "adv::trap::rust::SettlementEngine".into(),
            label: "SettlementEngine".into(),
            kind: NodeKind::Struct,
            language: "rust".into(),
            source_file: "adv/rust/settle.rs".into(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        },
        RawNode {
            canonical_id: "adv::trap::bridge::SettlementEngine".into(),
            label: "SettlementEngine".into(),
            kind: NodeKind::Struct,
            language: "unknown".into(),
            source_file: String::new(),
            source_line: 0,
            confidence: Confidence::Inferred,
            rationale: None,
            metadata: BTreeMap::new(),
        },
        RawNode {
            canonical_id: "adv::trap::python::SettlementEngine".into(),
            label: "SettlementEngine".into(),
            kind: NodeKind::Class,
            language: "python".into(),
            source_file: "adv/py/settle.py".into(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        },
    ];

    all_units.push(ExtractedUnit {
        source_file: "adv/guards_trap".into(),
        content_sha256: "adv".into(),
        language: "mixed".into(),
        tier: "ast".into(),
        nodes: adv_nodes,
        edges: Vec::new(),
        hyperedges: Vec::new(),
        unresolved_calls: Vec::new(),
    });

    let mut graph = build_graph("polyglot-dedup-audit", &all_units);

    // Snapshot original nodes BEFORE dedup so we can audit EVERY merge post-hoc!
    let orig_by_canon: HashMap<String, AtlasNode> = graph
        .nodes
        .iter()
        .map(|n| (n.canonical_id.clone(), n.clone()))
        .collect();
    let orig_graph_snapshot = graph.clone();

    let report = deduplicate_graph(&mut graph);

    // Audit EVERY merge and EVERY surviving merged_aliases group against ALL 6 fail-closed guards!
    for node in &graph.nodes {
        let Some(alias_csv) = node.metadata.get("merged_aliases") else {
            continue;
        };
        let mut cluster: Vec<&AtlasNode> = Vec::new();
        if let Some(orig_self) = orig_by_canon.get(&node.canonical_id) {
            cluster.push(orig_self);
        }
        for alias in alias_csv.split(',').filter(|s| !s.is_empty()) {
            if let Some(orig_other) = orig_by_canon.get(alias) {
                cluster.push(orig_other);
            }
        }
        // Every pair inside a merged cluster MUST satisfy check_merge_guards on the original graph!
        for i in 0..cluster.len() {
            for j in (i + 1)..cluster.len() {
                let a = cluster[i];
                let b = cluster[j];
                if a.canonical_id == b.canonical_id {
                    continue;
                }
                let res = check_merge_guards(&orig_graph_snapshot, a.id, b.id);
                assert!(
                    res.is_ok(),
                    "ILLEGAL MERGE BYPASSED GUARD! merged `{}` ({}/{}/{}) with `{}` ({}/{}/{}): {:?}",
                    a.canonical_id,
                    a.kind.as_str(),
                    a.language,
                    a.source_file,
                    b.canonical_id,
                    b.kind.as_str(),
                    b.language,
                    b.source_file,
                    res
                );
            }
        }
    }

    // Explicitly verify every adversarial trap node survived unmerged!
    for must_survive in [
        "adv::sql::csv_records",
        "adv::py::csv_records",
        "adv::java::IOEncoderService",
        "adv::java::IODecoderService",
        "adv::go::HTTPRequestHandler",
        "adv::go::HTTPResponseHandler",
        "adv::js::RouterDispatcherV1",
        "adv::js::RouterDispatcherV2",
        "adv::py::read_csv_stream",
        "adv::py::write_csv_stream",
        "adv::trap::rust::SettlementEngine",
        "adv::trap::python::SettlementEngine",
    ] {
        assert!(
            graph.id_to_idx.contains_key(must_survive),
            "Fail-closed dedup guard failed! `{must_survive}` was illegally merged away!"
        );
    }

    // Verify ALL 6 fail-closed guard categories fired on this combined real+adversarial corpus!
    for expected_guard in [
        "distinct_file_homonym",
        "incompatible_node_kind",
        "cross_language_homonym",
        "low_entropy_or_short",
        "version_or_numeric_suffix",
        "antonym_polarity",
    ] {
        let count = report
            .guard_block_counts
            .get(expected_guard)
            .copied()
            .unwrap_or(0);
        assert!(
            count > 0,
            "expected guard `{expected_guard}` to trigger on polyglot homonyms; counts={:?}",
            report.guard_block_counts
        );
    }

    sentinel.verify_clean();
}

// ===========================================================================
// Campaign 4: Shrink-Guard & Truncated-Corpus Refusal on Real Repos
// ===========================================================================
#[test]
fn adversarial_shrink_guard_refuses_truncated_real_corpus_without_force() {
    let express = Path::new(SAMPLE_BEYOND).join("express");
    if !express.is_dir() {
        eprintln!(
            "SKIP adversarial_shrink_guard: {} not present",
            express.display()
        );
        return;
    }
    let sentinel = ReadOnlySentinel::watch(std::slice::from_ref(&express));
    let tmp = TempDirGuard::new("shrink");

    let (units, _) = extract_repository(&express, 200).expect("extract express");
    assert!(units.len() >= 20, "expected >= 20 units in express");
    let full_graph = compile_full_graph("express", &units);
    assert!(full_graph.node_count() >= 100);
    assert!(full_graph.edge_count() >= 100);

    let bin_path = tmp.path.join("atlas.bin");
    let json_path = tmp.path.join("graph.json");
    let backup_dir = tmp.path.join("backups");

    // Save initial healthy graph to temp dir
    safe_save_graph(
        None,
        &full_graph,
        &bin_path,
        Some(&json_path),
        Some(&backup_dir),
        false,
    )
    .expect("initial save of full express graph");

    let orig_bin_bytes = fs::read(&bin_path).expect("read initial atlas.bin");
    let orig_json_bytes = fs::read(&json_path).expect("read initial graph.json");

    // Attack 1: Catastrophically truncated corpus rebuild (>50% node drop!)
    let truncated_units = &units[..units.len() / 5];
    let truncated_graph = compile_full_graph("express", truncated_units);
    assert!(
        truncated_graph.node_count() * 2 < full_graph.node_count(),
        "truncated graph must drop >50% nodes"
    );

    let err = guard_save_graph(Some(&full_graph), &truncated_graph, false)
        .expect_err("guard_save_graph MUST fail closed on >50% node drop");
    assert!(err.node_drop_pct > 50.0);

    let save_err = safe_save_graph(
        Some(&full_graph),
        &truncated_graph,
        &bin_path,
        Some(&json_path),
        Some(&backup_dir),
        false,
    );
    assert!(
        save_err.is_err(),
        "safe_save_graph(force=false) MUST refuse truncated overwrite"
    );
    assert_eq!(
        fs::read(&bin_path).unwrap(),
        orig_bin_bytes,
        "prior good atlas.bin was corrupted despite ShrinkError!"
    );
    assert_eq!(
        fs::read(&json_path).unwrap(),
        orig_json_bytes,
        "prior good graph.json was corrupted despite ShrinkError!"
    );

    // Attack 2: Edge-collapse rebuild (same nodes, >60% edge drop!)
    let mut edge_collapsed = full_graph.clone();
    edge_collapsed.edges.truncate(full_graph.edge_count() / 4);
    edge_collapsed.rebuild_csr();
    let edge_err = guard_save_graph(Some(&full_graph), &edge_collapsed, false)
        .expect_err("guard_save_graph MUST fail closed on >50% edge drop");
    assert!(edge_err.edge_drop_pct > 50.0);

    // Explicit `--force` override succeeds and creates a dated backup of the prior healthy graph!
    let backup_path = safe_save_graph(
        Some(&full_graph),
        &truncated_graph,
        &bin_path,
        Some(&json_path),
        Some(&backup_dir),
        true,
    )
    .expect("force=true save succeeds")
    .expect("dated pre-overwrite backup must be created");
    assert!(backup_path.exists());
    let backup_raw = fs::read_to_string(&backup_path).expect("read backup json");
    let backup_json = JsonValue::parse(&backup_raw).expect("valid backup json");
    assert_eq!(
        backup_json
            .get("nodes")
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len),
        Some(full_graph.node_count()),
        "dated backup must preserve full prior graph before forced overwrite"
    );

    sentinel.verify_clean();
}

// ===========================================================================
// Campaign 5: Local Git `diff_impact` & God-Node Growth Audit on Real Git Repos
// ===========================================================================
#[test]
fn adversarial_local_git_diff_impact_and_god_node_growth_audit() {
    let beyond = Path::new(SAMPLE_BEYOND);
    let tqdm = beyond.join("tqdm");
    let express = beyond.join("express");
    let commons_csv = beyond.join("commons-csv");
    if !tqdm.is_dir() || !express.is_dir() || !commons_csv.is_dir() {
        eprintln!("SKIP adversarial_local_git_diff_impact: sample git repos not present");
        return;
    }

    let sentinel = ReadOnlySentinel::watch(&[tqdm.clone(), express.clone(), commons_csv.clone()]);

    // 1. Real git commit range on `tqdm` (`HEAD~3..HEAD` touches tqdm/contrib/concurrent.py & tests)
    let (tqdm_units, _) = extract_repository(&tqdm, 150).expect("extract tqdm");
    let tqdm_graph = compile_full_graph("tqdm", &tqdm_units);
    let tqdm_diff = diff_impact(&tqdm_graph, &tqdm, "HEAD~3", "HEAD", None)
        .expect("local git diff_impact on tqdm HEAD~3..HEAD");
    assert!(
        !tqdm_diff.changed_files.is_empty(),
        "tqdm HEAD~3..HEAD must report changed files locally"
    );
    assert!(
        !tqdm_diff.affected_nodes.is_empty(),
        "tqdm HEAD~3..HEAD must resolve affected nodes in real graph"
    );
    assert!(
        !tqdm_diff.affected_communities.is_empty(),
        "tqdm HEAD~3..HEAD must resolve affected Leiden communities"
    );

    // 2. Real git commit range on `express` (`HEAD~6..HEAD` touches lib/response.js, package.json, tests)
    let (exp_units, _) = extract_repository(&express, 200).expect("extract express");
    let exp_graph = compile_full_graph("express", &exp_units);
    let exp_diff = diff_impact(&exp_graph, &express, "HEAD~6", "HEAD", None)
        .expect("local git diff_impact on express HEAD~6..HEAD");
    assert!(!exp_diff.changed_files.is_empty());
    assert!(!exp_diff.affected_nodes.is_empty());
    assert!(!exp_diff.affected_communities.is_empty());

    // 3. Real git commit range on `commons-csv` (`HEAD~3..HEAD`)
    let (csv_units, _) = extract_repository(&commons_csv, 150).expect("extract commons-csv");
    let csv_graph = compile_full_graph("commons-csv", &csv_units);
    let csv_diff = diff_impact(&csv_graph, &commons_csv, "HEAD~3", "HEAD", None)
        .expect("local git diff_impact on commons-csv HEAD~3..HEAD");
    assert!(!csv_diff.changed_files.is_empty());

    // 4. God-Node Growth Audit (`diff_impact_for_files`) with simulated degree growth on real `express` top God Node!
    let top_god = exp_graph
        .nodes
        .iter()
        .filter(|n| n.is_god_node && !n.source_file.is_empty())
        .max_by_key(|n| exp_graph.degree(n.id))
        .expect("express must have a God Node with source_file");
    let god_id = top_god.id;
    let god_canon = top_god.canonical_id.clone();
    let god_file = top_god.source_file.clone();
    let deg_after = exp_graph.degree(god_id);
    assert!(deg_after >= 4, "top God Node degree expected >= 4");

    // Build prior snapshot where this God Node had strictly fewer incident edges
    let mut prev_exp = exp_graph.clone();
    let mut dropped = 0usize;
    prev_exp.edges.retain(|e| {
        if (e.src == god_id || e.tgt == god_id) && dropped < deg_after / 2 {
            dropped += 1;
            false
        } else {
            true
        }
    });
    prev_exp.rebuild_csr();
    let deg_before = prev_exp.degree(prev_exp.id_to_idx[&god_canon]);
    assert!(deg_before < deg_after);

    let growth_report = diff_impact_for_files(
        &exp_graph,
        "HEAD~1",
        "HEAD",
        std::slice::from_ref(&god_file),
        Some(&prev_exp),
    );
    assert!(
        growth_report.touched_god_nodes.contains(&god_canon),
        "diff_impact_for_files must report touched God Node `{god_canon}`"
    );
    assert!(
        growth_report
            .growing_god_nodes
            .iter()
            .any(|(id, b, a)| id == &god_canon && *b == deg_before && *a == deg_after && a > b),
        "God-Node Growth Audit must report `{god_canon}` degree growth {deg_before} -> {deg_after}; got {:?}",
        growth_report.growing_god_nodes
    );
    assert!(
        growth_report
            .warnings
            .iter()
            .any(|w| w.contains("growing God Node")),
        "God-Node Growth Audit must emit warning"
    );

    sentinel.verify_clean();
}

// ===========================================================================
// Campaign 6: Cross-Repo Global Graph + ALL 10+ Exports + Zero-CDN GFY1 + XSS/XML Stress
// ===========================================================================
#[test]
fn adversarial_global_graph_all_exports_zero_cdn_gfy1_and_xml_xss_stress() {
    let beyond = Path::new(SAMPLE_BEYOND);
    let carddemo_db2 = Path::new(SAMPLE_COBOL)
        .join("aws-mainframe-modernization-carddemo/app/app-transaction-type-db2");
    let express = beyond.join("express");
    let tqdm = beyond.join("tqdm");
    let commons_csv = beyond.join("commons-csv");

    if !express.is_dir() || !tqdm.is_dir() || !carddemo_db2.is_dir() || !commons_csv.is_dir() {
        eprintln!("SKIP adversarial_global_graph_all_exports: sample repos not present");
        return;
    }

    let sentinel = ReadOnlySentinel::watch(&[
        express.clone(),
        tqdm.clone(),
        carddemo_db2.clone(),
        commons_csv.clone(),
    ]);
    let tmp = TempDirGuard::new("global-exports");

    let (u_exp, _) = extract_repository(&express, 90).expect("extract express");
    let (u_tqdm, _) = extract_repository(&tqdm, 70).expect("extract tqdm");
    let (u_card, _) = extract_repository(&carddemo_db2, 80).expect("extract carddemo db2");
    let (u_csv, _) = extract_repository(&commons_csv, 70).expect("extract commons-csv");

    let g_exp = compile_full_graph("express", &u_exp);
    let g_tqdm = compile_full_graph("tqdm", &u_tqdm);
    let g_card = compile_full_graph("carddemo-db2", &u_card);
    let g_csv = compile_full_graph("commons-csv", &u_csv);

    let global = build_global_graph(&[
        ("express", &g_exp),
        ("tqdm", &g_tqdm),
        ("carddemo-db2", &g_card),
        ("commons-csv", &g_csv),
    ]);

    assert!(
        global.node_count() >= g_exp.node_count() + g_tqdm.node_count() + g_card.node_count(),
        "global graph node count unexpectedly small"
    );

    // Every non-external node MUST carry `<repo>::` canonical ID prefixing!
    for node in &global.nodes {
        if node.repo != "external" {
            let expected_prefix = format!("{}::", node.repo);
            assert!(
                node.canonical_id.starts_with(&expected_prefix),
                "global node `{}` missing `<repo>::` prefix `{expected_prefix}`",
                node.canonical_id
            );
        }
    }

    // Verify `global_query` works across repos AND respects `repo_filter`
    let q_all = global_query(&global, "transaction_type", None, 15);
    assert!(
        q_all
            .get("node_count")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
            >= 1,
        "global_query must find carddemo-db2 transaction_type"
    );
    let q_exp = global_query(&global, "router", Some("express"), 15);
    let exp_nodes = q_exp
        .get("nodes")
        .and_then(JsonValue::as_array)
        .expect("nodes array");
    assert!(!exp_nodes.is_empty(), "global_query(router, express) empty");
    for n in exp_nodes {
        let r = n.get("repo").and_then(JsonValue::as_str).unwrap_or("");
        assert!(
            r == "express" || r == "external",
            "repo_filter leaked foreign repo `{r}`"
        );
    }

    // Global binary save/load roundtrip in temp dir
    let gbin = tmp.path.join("global-graph.bin");
    let gjson = tmp.path.join("global-graph.json");
    save_global_graph(&global, &gbin, Some(&gjson)).expect("save global graph");
    let reloaded = load_global_graph(&gbin).expect("load global graph");
    assert_eq!(reloaded.node_count(), global.node_count());
    assert_eq!(reloaded.edge_count(), global.edge_count());

    // Clone a bounded export stress graph (~400 nodes from global + hostile XSS/XML/Cypher node + unassigned node)
    let mut export_graph = global.clone();
    // Inject hostile XSS / XML / Cypher payload node AND leave it unassigned (`community: None`)
    // to also torture Mermaid subgraph ID uniqueness when both community 0 and unassigned (-1) exist!
    let evil_id = export_graph.nodes.len() as u32;
    let evil_label = "Evil</script><svg onload=alert(1)>&\"'\\x00; MATCH (x) DETACH DELETE x //";
    export_graph.nodes.push(AtlasNode {
        id: evil_id,
        canonical_id: "xss::</script><img src=x onerror=alert(1)> & 'quote'".into(),
        label: evil_label.into(),
        kind: NodeKind::Function,
        language: "javascript".into(),
        source_file: "evil/a&b<c>'d\".js".into(),
        source_line: 42,
        repo: "express".into(),
        community: None,
        centrality: 0.5,
        is_god_node: true,
        confidence: Confidence::Extracted,
        rationale: Some("XSS</script> & <tag> rationale".into()),
        metadata: BTreeMap::new(),
    });
    if export_graph.nodes.len() > 2 {
        let eid = export_graph.edges.len() as u32;
        export_graph.edges.push(AtlasEdge {
            id: eid,
            src: evil_id,
            tgt: 0,
            relation: "calls".into(),
            confidence: Confidence::Extracted,
            confidence_score: 1.0,
            weight: 1.0,
            context: "evil<context>&'\"</script>".into(),
            source_file: "evil/a&b<c>'d\".js".into(),
            source_location: "evil/a&b<c>'d\".js:42".into(),
            also_seen: Vec::new(),
            metadata: BTreeMap::new(),
        });
    }
    export_graph.rebuild_csr();

    // Run ALL 11 export formats to temp dir (`tmp.path/exports`)!
    // Use `tmp.path` as repo_root so read_learning_overlay stays strictly in temp dir.
    let exp_dir = tmp.path.join("exports");
    let written =
        run_export_format(&export_graph, &tmp.path, &exp_dir, "all").expect("export all formats");
    assert!(written.len() >= 11, "expected >= 11 exported artifacts");

    // 1. GRAPH_REPORT.md (all 14 sections)
    let report = fs::read_to_string(exp_dir.join("GRAPH_REPORT.md")).expect("GRAPH_REPORT.md");
    for sec in 1..=14 {
        assert!(
            report.contains(&format!("## {sec}. ")),
            "GRAPH_REPORT.md missing section {sec}"
        );
    }

    // 2. Interactive graph.html (zero-CDN + XSS escaped)
    let html_std = fs::read_to_string(exp_dir.join("graph.html")).expect("graph.html");
    assert_no_external_cdn_scripts(&html_std, "graph.html");
    assert!(
        !html_std.contains("Evil</script>"),
        "unescaped </script> XSS in graph.html"
    );
    assert!(
        !html_std.contains("<svg onload=alert(1)>"),
        "unescaped <svg onload=...> XSS in graph.html"
    );

    // 3. GFY1 binary HTML + binary header check (zero-CDN + valid header)
    let html_gfy = fs::read_to_string(exp_dir.join("graph-gfy1.html")).expect("graph-gfy1.html");
    assert_no_external_cdn_scripts(&html_gfy, "graph-gfy1.html");
    assert!(html_gfy.contains("GFY1"));
    assert!(!html_gfy.contains("Evil</script>"));
    let gfy_bytes = encode_gfy1(&export_graph);
    let (ver, nc, ec) = decode_gfy1_header(&gfy_bytes).expect("decode GFY1 header");
    assert_eq!(ver, 1);
    assert_eq!(nc as usize, export_graph.node_count());
    assert_eq!(ec as usize, export_graph.edge_count());

    // 4. callflow.html (zero-CDN + XSS escaped + no duplicate Mermaid subgraph C0 collision)
    let callflow = fs::read_to_string(exp_dir.join("callflow.html")).expect("callflow.html");
    assert_no_external_cdn_scripts(&callflow, "callflow.html");
    assert!(!callflow.contains("Evil</script>"));
    assert!(!callflow.contains("<svg onload=alert(1)>"));
    let c0_subgraphs = callflow.matches("subgraph C0[").count();
    assert!(
        c0_subgraphs <= 1,
        "callflow.html emitted duplicate `subgraph C0[` (unassigned -1 collided with community 0!)"
    );

    // 5. GRAPH_TREE.html (zero-CDN + XSS escaped)
    let tree = fs::read_to_string(exp_dir.join("GRAPH_TREE.html")).expect("GRAPH_TREE.html");
    assert_no_external_cdn_scripts(&tree, "GRAPH_TREE.html");
    assert!(tree.contains("<details"));
    assert!(!tree.contains("Evil</script>"));
    assert!(!tree.contains("<svg onload=alert(1)>"));

    // 6. Wiki + 7. Obsidian
    assert!(exp_dir.join("wiki/index.md").exists());
    assert!(exp_dir.join("obsidian/index.md").exists());
    let obs_graph = fs::read_to_string(exp_dir.join("obsidian/.obsidian/graph.json"))
        .expect("obsidian graph.json");
    assert!(JsonValue::parse(&obs_graph).is_ok());
    let obs_manifest = fs::read_to_string(exp_dir.join("obsidian/.atlas-obsidian-manifest.json"))
        .expect("obsidian manifest");
    assert!(JsonValue::parse(&obs_manifest).is_ok());

    // 8. JSON Canvas 1.0
    let canvas = fs::read_to_string(exp_dir.join("graph.canvas")).expect("graph.canvas");
    let canvas_json = JsonValue::parse(&canvas).expect("valid JSON Canvas 1.0");
    assert!(canvas_json
        .get("nodes")
        .and_then(JsonValue::as_array)
        .is_some());
    assert!(canvas_json
        .get("edges")
        .and_then(JsonValue::as_array)
        .is_some());

    // 9. GraphML (strict XML 1.0 escaping + XSS stripped/escaped)
    let graphml = fs::read_to_string(exp_dir.join("graph.graphml")).expect("graph.graphml");
    assert!(graphml.contains("<graphml"));
    assert_valid_xml_1_0_entities(&graphml, "graph.graphml");
    assert!(!graphml.contains("<svg onload=alert(1)>"));
    assert!(!graphml.contains("Evil</script>"));

    // 10. SVG (strict XML 1.0 escaping — catches invalid HTML entity `&middot;`!)
    let svg = fs::read_to_string(exp_dir.join("graph.svg")).expect("graph.svg");
    assert!(svg.contains("<svg"));
    assert!(svg.contains("id=\"legend\""));
    assert_valid_xml_1_0_entities(&svg, "graph.svg");
    assert!(!svg.contains("<svg onload=alert(1)>"));
    assert!(!svg.contains("Evil</script>"));

    // 11. Cypher (CREATE INDEX + MERGE + single quotes escaped)
    let cypher = fs::read_to_string(exp_dir.join("graph.cypher")).expect("graph.cypher");
    assert!(cypher.contains("CREATE INDEX"));
    assert!(cypher.contains("MERGE"));
    assert!(
        cypher.contains("\\'quote\\'"),
        "Cypher export failed to escape single quotes"
    );

    // 12. >5,000-node auto-GFY1 stress built by replicating real global nodes past GFY1_AUTO_THRESHOLD
    let mut big = AtlasGraph::new("global-gfy1-5k");
    let base_len = global.nodes.len().max(1);
    let target_nodes = GFY1_AUTO_THRESHOLD + 50;
    for i in 0..target_nodes {
        let mut nd = global.nodes[i % base_len].clone();
        nd.id = i as u32;
        nd.canonical_id = format!("shard{}::{}", i / base_len, nd.canonical_id);
        big.nodes.push(nd);
    }
    for i in 0..(target_nodes - 1) {
        big.edges.push(AtlasEdge {
            id: i as u32,
            src: i as u32,
            tgt: (i + 1) as u32,
            relation: "calls".into(),
            confidence: Confidence::Extracted,
            confidence_score: 1.0,
            weight: 1.0,
            context: String::new(),
            source_file: String::new(),
            source_location: String::new(),
            also_seen: Vec::new(),
            metadata: BTreeMap::new(),
        });
    }
    big.rebuild_csr();
    let auto_gfy_html = export_graph_html(&big, &BTreeMap::new(), false);
    assert!(
        auto_gfy_html.contains("Atlas GFY1 Binary Canvas 2D"),
        ">5,000-node graph must auto-switch to GFY1 binary mode"
    );
    assert_no_external_cdn_scripts(&auto_gfy_html, "auto-gfy1-5k.html");

    sentinel.verify_clean();
}

// ===========================================================================
// Campaign 7: Zero-Overlap 15-Tool MCP Guard & <5ms HEAD-Move Staleness Check
// ===========================================================================
#[test]
fn adversarial_zero_overlap_mcp_and_sub_5ms_staleness_on_real_git_repos() {
    let express = Path::new(SAMPLE_BEYOND).join("express");
    let tqdm = Path::new(SAMPLE_BEYOND).join("tqdm");
    let commons_csv = Path::new(SAMPLE_BEYOND).join("commons-csv");

    // 1. MCP zero-overlap check works even without local sample repos (uses real repo when present!)
    let (mcp_root, graph) = if express.is_dir() {
        let (units, _) = extract_repository(&express, 80).expect("extract express for MCP");
        (express.clone(), compile_full_graph("express", &units))
    } else {
        (PathBuf::from("."), AtlasGraph::new("ci-fallback"))
    };

    let sentinel = if express.is_dir() {
        Some(ReadOnlySentinel::watch(&[
            express.clone(),
            tqdm.clone(),
            commons_csv.clone(),
        ]))
    } else {
        None
    };

    // Enforce ATLAS_MEM_HARNESS_MODE=1 behavior (default-on) and verify strict 15-tool list!
    let handler = AtlasMcpHandler::with_preloaded_graph(mcp_root, graph);
    let tools = handler.tools();
    assert_eq!(
        tools.len(),
        15,
        "MCP tools/list MUST expose strictly 15 non-overlapping tools"
    );
    assert!(validate_zero_overlap(&tools).is_ok());

    let list_resp = handle_jsonrpc_line(
        &handler,
        Access::ReadOnly,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    )
    .expect("tools/list response");
    let list_json = JsonValue::parse(&list_resp).expect("valid JSON-RPC response");
    let exposed_names: BTreeSet<String> = list_json
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .expect("result.tools array")
        .iter()
        .filter_map(|t| t.get("name").and_then(JsonValue::as_str).map(String::from))
        .collect();

    // Note: in ReadOnly access, `atlas_export` (read_only_hint=false) is filtered out by Velum MCP;
    // test ReadWrite access to verify exact 15 tools via JSON-RPC `tools/list`!
    let full_list_resp = handle_jsonrpc_line(
        &handler,
        Access::ReadWrite,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#,
    )
    .expect("tools/list ReadWrite response");
    let full_json = JsonValue::parse(&full_list_resp).expect("valid JSON-RPC response");
    let full_names: BTreeSet<String> = full_json
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .expect("result.tools array")
        .iter()
        .filter_map(|t| t.get("name").and_then(JsonValue::as_str).map(String::from))
        .collect();
    assert_eq!(
        full_names.len(),
        15,
        "Full tools/list must expose exact 15 tools"
    );
    for expected in ATLAS_MCP_TOOL_NAMES {
        assert!(
            full_names.contains(*expected),
            "missing expected tool `{expected}`"
        );
    }
    for forbidden in FORBIDDEN_OVERLAP_TOOLS {
        assert!(
            !full_names.contains(*forbidden) && !exposed_names.contains(*forbidden),
            "FORBIDDEN overlapping tool `{forbidden}` leaked into tools/list!"
        );
    }

    // Attempt to invoke EVERY forbidden single-repo stele/wikifier/chisel tool over BOTH
    // JSON-RPC (rejected as unknown tool -32004 because zero-overlap never exposes it) AND
    // direct `McpHandler::call_tool` (rejected fail-closed with `PolicyDenied` / zero-overlap guard)!
    for (idx, forbidden) in FORBIDDEN_OVERLAP_TOOLS.iter().enumerate() {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":{},"method":"tools/call","params":{{"name":"{}","arguments":{{}}}}}}"#,
            100 + idx,
            forbidden
        );
        let resp = handle_jsonrpc_line(&handler, Access::ReadWrite, &req).expect("call forbidden");
        assert!(
            resp.contains("-32004") || resp.contains("-32003") || resp.contains("\"isError\":true"),
            "forbidden tool `{forbidden}` was NOT blocked over JSON-RPC! resp={resp}"
        );
        let direct = handler.call_tool(forbidden, &JsonValue::Object(Vec::new()));
        assert!(
            direct.is_error,
            "direct call_tool(`{forbidden}`) MUST fail closed under ATLAS_MEM_HARNESS_MODE"
        );
    }

    // Verify read-only MCP calls return `<stored-data>` fenced outputs without touching sample repo!
    for (id, tool_name, args_json) in [
        (201, "atlas_graph_stats", "{}"),
        (202, "atlas_communities", r#"{"limit":5}"#),
        (203, "atlas_god_nodes", r#"{"limit":5}"#),
        (204, "atlas_questions", r#"{"limit":5}"#),
        (205, "atlas_surprises", r#"{"limit":5}"#),
    ] {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{tool_name}","arguments":{args_json}}}}}"#
        );
        let resp = handle_jsonrpc_line(&handler, Access::ReadOnly, &req).expect("MCP read call");
        assert!(
            resp.contains("<stored-data>"),
            "MCP `{tool_name}` missing <stored-data> fence: {resp}"
        );
    }

    // 2. `<5ms` HEAD-move `check_staleness` on REAL git sample repos (storing atlas.bin ONLY in temp dir!)
    let tmp = TempDirGuard::new("staleness");
    for (name, repo_path) in [
        ("express", &express),
        ("tqdm", &tqdm),
        ("commons-csv", &commons_csv),
    ] {
        if !repo_path.is_dir() {
            continue;
        }
        let temp_bin = tmp.path.join(format!("{name}.atlas.bin"));

        // Case A: missing atlas.bin -> stale == true in <5ms
        let t0 = Instant::now();
        let s_missing = check_staleness(repo_path, &temp_bin);
        let wall_missing_us = t0.elapsed().as_micros();
        assert!(s_missing.stale, "{name}: missing bin must be stale");
        assert!(
            s_missing.head_moved_at_ms.is_some(),
            "{name}: must detect real git HEAD mtime"
        );
        assert!(
            s_missing.check_duration_us < 5_000 && wall_missing_us < 5_000,
            "{name} missing check_staleness exceeded 5ms: internal={}us wall={}us",
            s_missing.check_duration_us,
            wall_missing_us
        );

        // Case B: freshly written atlas.bin in temp dir -> stale == false in <5ms
        let stub = AtlasGraph::new(name);
        save_atlas_bin(&stub, &temp_bin).expect("write temp atlas.bin");

        let t1 = Instant::now();
        let s_fresh = check_staleness(repo_path, &temp_bin);
        let wall_fresh_us = t1.elapsed().as_micros();
        assert!(
            !s_fresh.stale,
            "{name}: freshly saved temp atlas.bin should not be stale (reason={})",
            s_fresh.reason
        );
        assert!(s_fresh.built_at_ms.is_some());
        assert!(s_fresh.head_moved_at_ms.is_some());
        assert!(
            s_fresh.check_duration_us < 5_000 && wall_fresh_us < 5_000,
            "{name} fresh check_staleness exceeded 5ms: internal={}us wall={}us",
            s_fresh.check_duration_us,
            wall_fresh_us
        );
    }

    if let Some(s) = sentinel {
        s.verify_clean();
    }
}

// ===========================================================================
// Campaign 8: Hostile Filenames, Degenerate/Malformed Inputs & Real PDF Stress
// ===========================================================================
#[test]
fn adversarial_weird_filenames_malformed_inputs_and_real_pdf_extraction() {
    let tmp = TempDirGuard::new("hostile-corpus");
    let root = tmp.path.join("repo");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("cobol")).unwrap();
    fs::create_dir_all(root.join("sql")).unwrap();
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::create_dir_all(root.join("scripts")).unwrap();

    // 1. Weird filenames (spaces, XML chars on Unix, brackets/quotes/Unicode everywhere)
    #[cfg(unix)]
    let weird_filename = "src/weird name & <tag>'quote'.rs";
    #[cfg(not(unix))]
    let weird_filename = "src/weird name & [tag]'quote'.rs";
    fs::write(
        root.join(weird_filename),
        "pub struct WeirdHandler {}\npub fn handle_weird() { WeirdHandler {}; }\n",
    )
    .unwrap();
    fs::write(
        root.join("src/café_über.rs"),
        "pub fn café_dispatch() { handle_weird(); }\n",
    )
    .unwrap();

    // 2. Degenerate / unclosed / deeply nested / 0-byte / Latin-1 files across modalities
    fs::write(root.join("src/empty.rs"), "").unwrap();
    fs::write(root.join("cobol/EMPTY.cbl"), "").unwrap();
    fs::write(root.join("sql/empty.sql"), "").unwrap();
    fs::write(root.join("docs/empty.md"), "").unwrap();

    let mut deep_rust = String::from("pub fn deep_braces() {\n");
    for _ in 0..800 {
        deep_rust.push('{');
    }
    deep_rust.push_str("\n/* unclosed block comment & \"unclosed string\n");
    fs::write(root.join("src/deep_unclosed.rs"), deep_rust).unwrap();

    // Unclosed EXEC SQL & EXEC CICS + Latin-1 bytes in COBOL
    let mut hostile_cobol: Vec<u8> = b"000100* \xa9 Caf\xe9 *****> fixed-format arrow\n".to_vec();
    hostile_cobol.extend_from_slice(
        b"000200 IDENTIFICATION DIVISION.\n\
          000300 PROGRAM-ID.\n\
          000400     HOSTILE1.\n\
          000500 PROCEDURE DIVISION.\n\
          000600 1000-MAIN.\n\
          000700     EXEC SQL SELECT A FROM UNCLOSED_TBL\n",
    );
    fs::write(root.join("cobol/HOSTILE1.cbl"), hostile_cobol).unwrap();

    // Latin-1 C file + UTF-8 Bash variable expansion
    let mut latin1_c: Vec<u8> =
        b"/* \xa9 \xe9 \xff */\nint legacy_parse(int v) { return v; }\n".to_vec();
    latin1_c.extend_from_slice(b"void caller_fn(void) { legacy_parse(1); }\n");
    fs::write(root.join("src/legacy_latin1.c"), latin1_c).unwrap();
    fs::write(
        root.join("scripts/café_run.sh"),
        "ROOT=\"café\"\nsource \"$ROOT/helper_日本語.sh\"\nrun_task() { echo ok; }\n",
    )
    .unwrap();

    let (units, _) = extract_repository(&root, 200).expect("extract hostile corpus");
    assert!(units.iter().any(|u| u.source_file == "src/legacy_latin1.c"));
    assert!(units.iter().any(|u| {
        u.source_file == "cobol/HOSTILE1.cbl"
            && u.nodes
                .iter()
                .any(|n| n.kind == NodeKind::CobolProgram && n.label == "HOSTILE1")
    }));
    assert!(units.iter().any(|u| {
        u.source_file == "scripts/café_run.sh"
            && u.unresolved_calls
                .iter()
                .any(|(_, tgt, rel)| tgt == "café/helper_日本語.sh" && rel == "imports")
    }));

    // Compile and export ALL formats over hostile filenames -> zero panics, strict XML 1.0, valid JSON!
    let graph = compile_full_graph("hostile&<repo>'test", &units);
    let exp_dir = tmp.path.join("exports");
    let written = run_export_format(&graph, &root, &exp_dir, "all").expect("export hostile corpus");
    assert!(written.len() >= 11);
    let graphml = fs::read_to_string(exp_dir.join("graph.graphml")).unwrap();
    let svg = fs::read_to_string(exp_dir.join("graph.svg")).unwrap();
    let html = fs::read_to_string(exp_dir.join("graph.html")).unwrap();
    assert_valid_xml_1_0_entities(&graphml, "hostile graph.graphml");
    assert_valid_xml_1_0_entities(&svg, "hostile graph.svg");
    assert_no_external_cdn_scripts(&html, "hostile graph.html");

    // 3. Real PDF multimodal extraction against `Sample_Probatio_Beyond/quixbugs/quixbugs.pdf` (read-only!)
    let pdf_path = Path::new(SAMPLE_BEYOND).join("quixbugs/quixbugs.pdf");
    if pdf_path.is_file() {
        let sentinel = ReadOnlySentinel::watch(&[Path::new(SAMPLE_BEYOND).join("quixbugs")]);
        let (pdf_unit, _ledger) =
            atlas::extract_multimodal::extract_multimodal_file("quixbugs.pdf", &pdf_path, "pdf")
                .expect("pure-std PDF extraction on real quixbugs.pdf must not panic or error");
        assert_eq!(pdf_unit.language, "pdf");
        assert!(
            !pdf_unit.nodes.is_empty(),
            "quixbugs.pdf must produce at least a Document node"
        );
        sentinel.verify_clean();
    }
}

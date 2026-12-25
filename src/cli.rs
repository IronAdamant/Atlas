//! Command-line interface for `atlas`.
//!
//! Subcommands: `build`, `refresh`, `warm`, `query`, `path`, `explain`, `communities`,
//! `god-nodes`, `surprises`, `questions`, `cross-impact`, `diff-impact`, `global`, `prs`,
//! `export`, `hook`, `watch`, `ready`, `mcp`, `version`, `help`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::analytics::{find_surprising_connections, generate_questions};
use crate::build_jobs::record_completed_build;
use crate::detect::plain_path_string;
use crate::export_formats::{
    export_cypher, export_graphml, export_json_canvas, export_obsidian, export_svg,
};
use crate::export_html::{
    export_callflow_html, export_graph_html, export_tree_html, write_graph_html,
};
use crate::export_report::{export_wiki, write_graph_report};
use crate::global::{
    build_global_graph, default_global_graph_paths, global_query, load_global_graph,
    save_global_graph,
};
use crate::hooks::{
    build_and_save_repo, check_staleness, hooks_status, install_hooks, load_existing_graph,
    refresh_if_stale, resolve_atlas_dir, uninstall_hooks, BuildOptions, RefreshOptions,
    ATLAS_BIN_NAME,
};
use crate::impact::{diff_impact_filtered, try_cross_impact_filtered};
use crate::mcp::run_mcp_server_with_options;
use crate::mcp_safety::{parse_cli_opt_usize_flag, parse_cli_u64_flag, parse_cli_usize_flag};
use crate::mem_harness::read_learning_overlay;
use crate::path_guards::validate_cli_out_path;
use crate::project_root::{refuse_file_target, resolve_project_root, validate_safe_file_path};
use crate::prs::{analyze_pr_conflicts, PrFiles};
use crate::query::{explain_concept_filtered, query_subgraph_filtered, shortest_path};
pub use crate::ready::build_ready_json;
use crate::ready::{build_ready_json_for_canonical, build_ready_json_with_options};
use crate::rust_precision::RustFilter;
use crate::types::AtlasGraph;
use crate::velum::json::JsonValue;
use crate::velum::mcp::Access;
use crate::velum::root::validate_root_path;
use crate::warm::{error_warm_json, run_warm_cli, WarmOptions, DEFAULT_WAIT_MS, MAX_WARM_WAIT_MS};
use crate::watch::{watch_repo, WatchConfig, MAX_WATCH_DEBOUNCE_MS, MAX_WATCH_POLL_MS};

/// Executes any single export format or `all`, returning the list of written file paths.
pub fn run_export_format(
    graph: &AtlasGraph,
    repo_root: &Path,
    out_dir: &Path,
    format: &str,
) -> Result<Vec<PathBuf>, String> {
    let safe_out = validate_cli_out_path(out_dir)?;
    let out_dir = safe_out.as_path();
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("create export dir {}: {e}", out_dir.display()))?;

    let normalized = format.trim().to_ascii_lowercase();
    let formats: Vec<&str> = if normalized == "all" {
        vec![
            "report", "html", "gfy1", "callflow", "tree", "wiki", "obsidian", "canvas", "graphml",
            "svg", "cypher",
        ]
    } else {
        vec![normalized.as_str()]
    };

    // Read-only learning overlay signals (never mutates any foreign store).
    let overlay_bundle = read_learning_overlay(repo_root, None);
    let mut overlays: BTreeMap<String, String> = BTreeMap::new();
    for node in &graph.nodes {
        if let Some(ov) = overlay_bundle.status_for_node(node) {
            overlays.insert(node.canonical_id.clone(), ov.status.as_str().to_string());
        }
    }

    let mut written: Vec<PathBuf> = Vec::new();
    for fmt in formats {
        match fmt {
            "report" => {
                let surprises = find_surprising_connections(graph, 20);
                let questions = generate_questions(graph, 15);
                let bin_path = resolve_atlas_dir(repo_root).join(ATLAS_BIN_NAME);
                let stale = check_staleness(repo_root, &bin_path);
                let path = out_dir.join("GRAPH_REPORT.md");
                write_graph_report(
                    graph,
                    &surprises,
                    &questions,
                    None,
                    Some(&stale.reason),
                    &path,
                )?;
                written.push(path);
            }
            "html" => {
                let path = out_dir.join("graph.html");
                write_graph_html(graph, &overlays, false, &path)?;
                written.push(path);
            }
            "gfy1" => {
                let path = out_dir.join("graph-gfy1.html");
                let html = export_graph_html(graph, &overlays, true);
                fs::write(&path, html).map_err(|e| format!("write {}: {e}", path.display()))?;
                written.push(path);
            }
            "callflow" | "callflow-html" => {
                let path = out_dir.join("callflow.html");
                let html = export_callflow_html(graph);
                fs::write(&path, html).map_err(|e| format!("write {}: {e}", path.display()))?;
                written.push(path);
            }
            "tree" => {
                let path = out_dir.join("GRAPH_TREE.html");
                let html = export_tree_html(graph);
                fs::write(&path, html).map_err(|e| format!("write {}: {e}", path.display()))?;
                written.push(path);
            }
            "wiki" => {
                let wiki_dir = out_dir.join("wiki");
                let files = export_wiki(graph, &wiki_dir)?;
                written.extend(files);
            }
            "obsidian" => {
                let obs_dir = out_dir.join("obsidian");
                let files = export_obsidian(graph, &obs_dir)?;
                written.extend(files);
            }
            "canvas" => {
                let path = out_dir.join("graph.canvas");
                let content = export_json_canvas(graph);
                fs::write(&path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
                written.push(path);
            }
            "graphml" => {
                let path = out_dir.join("graph.graphml");
                let content = export_graphml(graph);
                fs::write(&path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
                written.push(path);
            }
            "svg" => {
                let path = out_dir.join("graph.svg");
                let content = export_svg(graph);
                fs::write(&path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
                written.push(path);
            }
            "cypher" => {
                let path = out_dir.join("graph.cypher");
                let content = export_cypher(graph);
                fs::write(&path, content).map_err(|e| format!("write {}: {e}", path.display()))?;
                written.push(path);
            }
            other => {
                return Err(format!(
                    "unknown export format '{other}' (expected: report|html|gfy1|callflow|tree|wiki|obsidian|canvas|graphml|svg|cypher|all)"
                ));
            }
        }
    }

    Ok(written)
}

fn default_repo() -> PathBuf {
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn raw_repo_from_args(args: &[String], positional: Option<&String>) -> PathBuf {
    flag_value(args, "--project-root")
        .or_else(|| flag_value(args, "--repo"))
        .or_else(|| positional.cloned())
        .map(PathBuf::from)
        .unwrap_or_else(default_repo)
}

fn resolve_dir_target(raw: &Path, allow_home_root: bool, action: &str) -> Result<PathBuf, String> {
    validate_root_path(raw, allow_home_root).map_err(|e| e.to_string())?;
    refuse_file_target(raw, action)?;
    require_dir_target(raw, action)?;
    resolve_project_root(raw, allow_home_root)
}

fn rust_filter_from_cli(args: &[String]) -> RustFilter {
    let include_tests = !has_flag(args, "--exclude-tests");
    RustFilter {
        include_tests,
        decl_kind: flag_value(args, "--decl-kind").map(|s| s.to_ascii_lowercase()),
        target_os: flag_value(args, "--target-os").map(|s| s.to_ascii_lowercase()),
        cfg_gate: flag_value(args, "--cfg-gate").map(|s| s.to_ascii_lowercase()),
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        if let Some(rest) = args[i].strip_prefix(&format!("{flag}=")) {
            return Some(rest.to_string());
        }
        i += 1;
    }
    None
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn reject_unknown_flags(
    cmd: &str,
    args: &[String],
    value_flags: &[&str],
    bool_flags: &[&str],
) -> Result<(), String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        if value_flags.contains(&a) {
            if i + 1 >= args.len() {
                return Err(format!("flag '{a}' requires a value for `atlas {cmd}`"));
            }
            i += 2;
            continue;
        }
        if bool_flags.contains(&a) {
            i += 1;
            continue;
        }
        if let Some((name, _)) = a.split_once('=') {
            if value_flags.contains(&name) {
                i += 1;
                continue;
            }
        }
        if a.starts_with('-') {
            return Err(format!(
                "unknown flag '{a}' for `atlas {cmd}` (run `atlas {cmd} --help`)"
            ));
        }
        i += 1;
    }
    Ok(())
}

fn positional_args(args: &[String], value_flags: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    let mut after_sep = false;
    while i < args.len() {
        let a = args[i].as_str();
        if !after_sep && a == "--" {
            after_sep = true;
            i += 1;
            continue;
        }
        if !after_sep {
            if value_flags.contains(&a) {
                i += 2;
                continue;
            }
            if a.starts_with('-') {
                i += 1;
                continue;
            }
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

fn load_repo_graph(repo: &Path, allow_home_root: bool) -> Result<(PathBuf, AtlasGraph), String> {
    let canonical = resolve_project_root(repo, allow_home_root)?;
    let graph = load_existing_graph(&resolve_atlas_dir(&canonical))?;
    Ok((canonical, graph))
}

fn print_help() {
    println!(
        "atlas {} — Zero-dependency pure-std Rust multi-modal & cross-repo knowledge graph engine\n\n\
USAGE:\n  atlas <command> [options]\n  atlas <command> --help\n\n\
COMMANDS:\n  \
build [dir] [--project-root <dir>] [--allow-home-root] [--warm] [--out <dir>] [--max-files <n>] [--exclude-hubs] [--force] [--json-graph] [--json]\n  \
refresh [dir] [--project-root <dir>] [--allow-home-root] [--warm] [--if-stale] [--force] [--out <dir>] [--json-graph] [--json]\n  \
warm [dir] [--project-root <dir>] [--allow-home-root] [--out <dir>] [--wait-ms <n>] [--background] [--max-files <n>] [--force] [--json]\n  \
query <query> [--project-root <dir>] [--max-nodes <n>] [--max-chars <n>] [--no-fuzzy] [--exclude-tests] [--target-os <os>] [--cfg-gate <g>] [--decl-kind <k>] [--json]\n  \
path <source> <target> [--project-root <dir>] [--max-depth <n>] [--json]\n  \
explain <query> [--project-root <dir>] [--exclude-tests] [--target-os <os>] [--json]\n  \
communities [--project-root <dir>] [--limit <n>] [--json]\n  \
god-nodes [--project-root <dir>] [--limit <n>] [--json]\n  \
surprises [--project-root <dir>] [--limit <n>] [--json]\n  \
questions [--project-root <dir>] [--limit <n>] [--json]\n  \
cross-impact <target...> [--project-root <dir>] [--max-hops <n>] [--exclude-tests] [--target-os <os>] [--json]\n  \
diff-impact [--base <ref>] [--head <ref>] [--project-root <dir>] [--exclude-tests] [--target-os <os>] [--json]\n  \
global build <repo...> [--out <path>] [--json]\n  \
global query <query> [--repo-filter <name>] [--limit <n>] [--graph <path>] [--json]\n  \
prs --input <prs.json> [--project-root <dir>] [--json]\n  \
export --format report|html|gfy1|callflow|tree|wiki|obsidian|canvas|graphml|svg|cypher|all [--project-root <dir>] [--out <dir>] [--json]\n  \
hook install|uninstall|status [--project-root <dir>] [--json]\n  \
watch [dir] [--project-root <dir>] [--out <dir>] [--debounce-ms <n>] [--poll-ms <n>] [--max-cycles <n>] [--json]\n  \
ready [--project-root <dir>] [--allow-home-root] [--json]\n  \
mcp [--project-root <dir>] [--allow-home-root] [--readonly] [--http <addr>]\n  \
version | help [command]",
        env!("CARGO_PKG_VERSION")
    );
}

fn command_help_text(cmd: &str) -> Option<&'static str> {
    Some(match cmd {
        "build" => {
            "Usage: atlas build [dir] [options]\n\n\
Build the Atlas knowledge graph for a repository or directory (refuses single files).\n\n\
Options:\n  \
--repo <dir>       Repository or folder to build (default: current directory)\n  \
--out <dir>        Explicit store directory (default: $ATLAS_DIR/<project-key> or <dir>/.atlas)\n  \
--max-files <n>    Maximum files to index (default: 10000)\n  \
--exclude-hubs     Exclude high-degree hub nodes during community clustering\n  \
--force            Overwrite even if the new graph shrinks sharply\n  \
--json-graph       Also write graph.json alongside atlas.bin\n  \
--deterministic    Omit wall-clock timestamp and HEAD SHA for reproducible output\n  \
--json             Print build summary as JSON"
        }
        "refresh" => {
            "Usage: atlas refresh [dir] [options]\n\n\
Rebuild the graph if HEAD moved since the last build.\n\n\
Options:\n  \
--project-root <dir>  Repository or folder to refresh (alias: --repo)\n  \
--allow-home-root     Allow $HOME or filesystem root explicitly\n  \
--warm                Run fast incremental mtime/git-status warm refresh\n  \
--if-stale            Skip rebuild if HEAD has not moved since the last build\n  \
--force               Overwrite even if the new graph shrinks sharply\n  \
--out <dir>           Explicit store directory\n  \
--max-files <n>       Maximum files to index (default: 10000)\n  \
--exclude-hubs        Exclude high-degree hubs during clustering\n  \
--json-graph          Also write graph.json alongside atlas.bin\n  \
--json                Print refresh outcome as JSON"
        }
        "warm" => {
            "Usage: atlas warm [dir] [options]\n\n\
Fast incremental mtime / git-status / git-diff refresh or non-blocking background warm-up.\n\n\
Options:\n  \
--project-root <dir>  Repository or folder to warm (alias: --repo)\n  \
--allow-home-root     Allow $HOME or filesystem root explicitly\n  \
--out <dir>           Explicit store directory\n  \
--wait-ms <n>         Bounded wait in ms before detaching (default: 5000)\n  \
--background          Start background warm-up immediately without blocking\n  \
--max-files <n>       Maximum files to index (default: 10000)\n  \
--force               Overwrite even if the new graph shrinks sharply\n  \
--json                Print warm outcome as JSON"
        }
        "query" => {
            "Usage: atlas query <query> [--repo <dir>] [--max-nodes <n>] [--max-chars <n>] [--no-fuzzy] [--json]\n\n\
Return the matched architectural subgraph for a concept, file, or symbol."
        }
        "path" => {
            "Usage: atlas path <source> <target> [--repo <dir>] [--max-depth <n>] [--json]\n\n\
Find the shortest architectural path between two symbols or files."
        }
        "explain" => {
            "Usage: atlas explain <query> [--repo <dir>] [--json]\n\n\
Explain a symbol, file, or concept with its neighborhood and community."
        }
        "communities" => {
            "Usage: atlas communities [--repo <dir>] [--limit <n>] [--json]\n\n\
List architectural communities (subsystems) detected in the graph."
        }
        "god-nodes" => {
            "Usage: atlas god-nodes [--repo <dir>] [--limit <n>] [--json]\n\n\
List high-centrality bridge and hub nodes in the graph."
        }
        "surprises" => {
            "Usage: atlas surprises [--repo <dir>] [--limit <n>] [--json]\n\n\
List unexpected cross-community and cross-modal edges."
        }
        "questions" => {
            "Usage: atlas questions [--repo <dir>] [--limit <n>] [--json]\n\n\
List architectural review questions derived from graph structure."
        }
        "cross-impact" => {
            "Usage: atlas cross-impact <target...> [--repo <dir>] [--max-hops <n>] [--json]\n\n\
Compute cross-modal and cross-repo blast radius for one or more known targets."
        }
        "diff-impact" => {
            "Usage: atlas diff-impact [--base <ref>] [--head <ref>] [--repo <dir>] [--prev <path>] [--json]\n\n\
Audit local git diff subsystem impact and God-Node growth (100% offline)."
        }
        "global" => {
            "Usage:\n  atlas global build <repo...> [--out <path>] [--json]\n  \
atlas global query <query> [--repo-filter <name>] [--limit <n>] [--graph <path>] [--json]\n\n\
Build or query a cross-repo global graph."
        }
        "prs" => {
            "Usage: atlas prs --input <prs.json> [--repo <dir>] [--json]\n\n\
Analyze subsystem conflicts across explicit PR file sets from a local JSON file (offline)."
        }
        "export" => {
            "Usage: atlas export --format <fmt> [--repo <dir>] [--out <dir>] [--json]\n\n\
Export graph artifacts (report|html|gfy1|callflow|tree|wiki|obsidian|canvas|graphml|svg|cypher|all)."
        }
        "hook" => {
            "Usage: atlas hook install|uninstall|status [--repo <dir>] [--json]\n\n\
Manage deterministic Git hooks (post-commit, post-checkout, post-merge, post-rewrite)."
        }
        "watch" => {
            "Usage: atlas watch [dir] [--out <dir>] [--debounce-ms <n>] [--poll-ms <n>] [--max-cycles <n>] [--json]\n\n\
Opt-in debounced file watcher that rebuilds on corpus changes."
        }
        "ready" => {
            "Usage: atlas ready [--repo <dir>] [--json]\n\n\
Report graph readiness, store location, staleness, behind_commits, and build state."
        }
        "mcp" => {
            "Usage: atlas mcp [--repo <dir>] [--readonly] [--http <addr>]\n\n\
Start the Atlas MCP server over stdio (default) or local HTTP."
        }
        "version" => "Usage: atlas version\n\nPrint the Atlas version.",
        _ => return None,
    })
}

fn wants_help(args: &[String]) -> bool {
    args.iter().any(|a| a == "--help" || a == "-h")
}

fn require_dir_target(path: &Path, action: &str) -> Result<(), String> {
    if path.is_file() {
        return Err(format!(
            "'{}' is a file, not a directory: pass the repository or folder path to {action}",
            path.display()
        ));
    }
    if !path.exists() {
        return Err(format!("path does not exist: {}", path.display()));
    }
    if !path.is_dir() {
        return Err(format!("path is not a directory: {}", path.display()));
    }
    Ok(())
}

fn format_bytes_human(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// Top-level CLI dispatcher returning a POSIX exit code.
pub fn run_cli(args: &[String]) -> i32 {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_help();
        return 0;
    };
    let rest = &args[1..];

    if matches!(cmd, "help" | "--help" | "-h") {
        if let Some(sub) = rest.first().map(String::as_str) {
            if let Some(text) = command_help_text(sub) {
                println!("{text}");
                return 0;
            }
            eprintln!("atlas error: unknown subcommand '{sub}' (run `atlas help`)");
            return 1;
        }
        print_help();
        return 0;
    }

    if wants_help(rest) {
        if let Some(text) = command_help_text(cmd) {
            println!("{text}");
            return 0;
        }
        eprintln!("atlas error: unknown subcommand '{cmd}' (run `atlas help`)");
        return 1;
    }

    if cmd == "ready" {
        return match cmd_ready(rest) {
            Ok(code) => code,
            Err(e) => {
                eprintln!("atlas error: {e}");
                1
            }
        };
    }

    let res: Result<(), String> = match cmd {
        "version" | "--version" | "-V" => {
            reject_unknown_flags("version", rest, &[], &[]).map(|()| {
                println!("atlas {}", env!("CARGO_PKG_VERSION"));
            })
        }
        "build" => cmd_build(rest),
        "refresh" => cmd_refresh(rest),
        "warm" | "--warm" => cmd_warm(rest),
        "query" => cmd_query(rest),
        "path" => cmd_path(rest),
        "explain" => cmd_explain(rest),
        "communities" => cmd_communities(rest),
        "god-nodes" => cmd_god_nodes(rest),
        "surprises" => cmd_surprises(rest),
        "questions" => cmd_questions(rest),
        "cross-impact" => cmd_cross_impact(rest),
        "diff-impact" => cmd_diff_impact(rest),
        "global" => cmd_global(rest),
        "prs" => cmd_prs(rest),
        "export" => cmd_export(rest),
        "hook" => cmd_hook(rest),
        "watch" => cmd_watch(rest),
        "mcp" => cmd_mcp(rest),
        other => Err(format!("unknown subcommand '{other}' (run `atlas help`)")),
    };

    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("atlas error: {e}");
            1
        }
    }
}

fn cmd_build(args: &[String]) -> Result<(), String> {
    reject_unknown_flags(
        "build",
        args,
        &[
            "--out",
            "--max-files",
            "--repo",
            "--project-root",
            "--wait-ms",
        ],
        &[
            "--allow-home-root",
            "--warm",
            "--background",
            "--exclude-hubs",
            "--force",
            "--deterministic",
            "--json-graph",
            "--json",
        ],
    )?;
    if has_flag(args, "--warm") {
        return cmd_warm(args);
    }
    let pos = positional_args(
        args,
        &[
            "--out",
            "--max-files",
            "--repo",
            "--project-root",
            "--wait-ms",
        ],
    );
    let allow_home = has_flag(args, "--allow-home-root");
    let repo = raw_repo_from_args(args, pos.first());
    let canonical = resolve_dir_target(&repo, allow_home, "build")?;
    let out_dir = match flag_value(args, "--out") {
        Some(p) => validate_cli_out_path(Path::new(&p))?,
        None => resolve_atlas_dir(&canonical),
    };
    let max_files = parse_cli_usize_flag(flag_value(args, "--max-files"), "--max-files", 10_000)?;
    let opts = BuildOptions {
        max_files,
        exclude_hubs: has_flag(args, "--exclude-hubs"),
        force: has_flag(args, "--force"),
        deterministic: has_flag(args, "--deterministic"),
        write_json_graph: has_flag(args, "--json-graph"),
    };
    let summary = build_and_save_repo(&canonical, &out_dir, &opts)?;
    record_completed_build(&out_dir, &summary);
    if has_flag(args, "--json") {
        println!("{}", summary.to_json().to_json_pretty());
    } else {
        let sensitive_note = if summary.skipped_sensitive > 0 {
            format!(", skipped {} sensitive", summary.skipped_sensitive)
        } else {
            String::new()
        };
        println!(
            "Built Atlas graph for '{}' in {}ms: {} files{}, {} nodes, {} edges, {} communities, {} god nodes -> {} ({})",
            summary.repo_name,
            summary.duration_ms,
            summary.file_count,
            sensitive_note,
            summary.node_count,
            summary.edge_count,
            summary.community_count,
            summary.god_node_count,
            plain_path_string(&summary.out_dir),
            format_bytes_human(summary.store_bytes)
        );
    }
    Ok(())
}

fn cmd_warm(args: &[String]) -> Result<(), String> {
    reject_unknown_flags(
        "warm",
        args,
        &[
            "--out",
            "--max-files",
            "--repo",
            "--project-root",
            "--wait-ms",
        ],
        &[
            "--allow-home-root",
            "--warm",
            "--if-stale",
            "--background",
            "--exclude-hubs",
            "--deterministic",
            "--json-graph",
            "--force",
            "--json",
        ],
    )?;
    let pos = positional_args(
        args,
        &[
            "--out",
            "--max-files",
            "--repo",
            "--project-root",
            "--wait-ms",
        ],
    );
    let allow_home = has_flag(args, "--allow-home-root");
    let repo = raw_repo_from_args(args, pos.first());
    let canonical = resolve_dir_target(&repo, allow_home, "warm")?;
    let out_dir = match flag_value(args, "--out") {
        Some(p) => validate_cli_out_path(Path::new(&p))?,
        None => resolve_atlas_dir(&canonical),
    };
    let opts = WarmOptions {
        wait_ms: parse_cli_u64_flag(flag_value(args, "--wait-ms"), "--wait-ms", DEFAULT_WAIT_MS)?
            .min(MAX_WARM_WAIT_MS),
        background: has_flag(args, "--background"),
        force: has_flag(args, "--force"),
        max_files: parse_cli_usize_flag(flag_value(args, "--max-files"), "--max-files", 10_000)?,
        allow_home_root: allow_home,
    };
    let json = match run_warm_cli(&canonical, &out_dir, &opts) {
        Ok(val) => val,
        Err(err) => {
            if has_flag(args, "--json") {
                println!(
                    "{}",
                    error_warm_json(&canonical, &out_dir, &err).to_json_string()
                );
            }
            return Err(err);
        }
    };
    if has_flag(args, "--json") {
        println!("{}", json.to_json_string());
    } else {
        let status = json
            .get("status")
            .and_then(JsonValue::as_str)
            .unwrap_or("ready");
        let health = json
            .get("health")
            .and_then(JsonValue::as_str)
            .unwrap_or("READY");
        println!("atlas warm status={status} health={health}");
    }
    Ok(())
}

fn cmd_refresh(args: &[String]) -> Result<(), String> {
    if has_flag(args, "--low-priority") {
        return Err(
            "--low-priority was removed because Atlas does not alter OS process priority; \
             wrap the command with `nice -n 19` (Unix) or `Start-Process -Priority` (Windows)"
                .to_string(),
        );
    }
    reject_unknown_flags(
        "refresh",
        args,
        &[
            "--out",
            "--max-files",
            "--repo",
            "--project-root",
            "--wait-ms",
        ],
        &[
            "--allow-home-root",
            "--warm",
            "--background",
            "--if-stale",
            "--force",
            "--exclude-hubs",
            "--json-graph",
            "--json",
        ],
    )?;
    if has_flag(args, "--warm") {
        return cmd_warm(args);
    }
    let pos = positional_args(
        args,
        &[
            "--out",
            "--max-files",
            "--repo",
            "--project-root",
            "--wait-ms",
        ],
    );
    let allow_home = has_flag(args, "--allow-home-root");
    let repo = raw_repo_from_args(args, pos.first());
    let canonical = resolve_dir_target(&repo, allow_home, "refresh")?;
    let out_dir = match flag_value(args, "--out") {
        Some(p) => validate_cli_out_path(Path::new(&p))?,
        None => resolve_atlas_dir(&canonical),
    };
    let opts = RefreshOptions {
        if_stale: has_flag(args, "--if-stale"),
        force: has_flag(args, "--force"),
        max_files: parse_cli_usize_flag(flag_value(args, "--max-files"), "--max-files", 10_000)?,
        exclude_hubs: has_flag(args, "--exclude-hubs"),
        write_json_graph: has_flag(args, "--json-graph"),
    };
    let outcome = refresh_if_stale(&canonical, &out_dir, &opts)?;
    if has_flag(args, "--json") {
        println!("{}", outcome.to_json().to_json_pretty());
    } else if outcome.skipped {
        println!(
            "Skipped refresh ({}) in {}us",
            outcome.reason, outcome.staleness.check_duration_us
        );
    } else {
        println!(
            "Refreshed graph ({}) in {}ms: {} nodes, {} edges -> {}",
            outcome.reason,
            outcome.duration_ms,
            outcome.node_count,
            outcome.edge_count,
            plain_path_string(&out_dir)
        );
    }
    Ok(())
}

fn cmd_query(args: &[String]) -> Result<(), String> {
    let vflags = [
        "--repo",
        "--project-root",
        "--max-nodes",
        "--max-chars",
        "--target-os",
        "--cfg-gate",
        "--decl-kind",
    ];
    reject_unknown_flags(
        "query",
        args,
        &vflags,
        &[
            "--allow-home-root",
            "--no-fuzzy",
            "--include-tests",
            "--exclude-tests",
            "--json",
        ],
    )?;
    let pos = positional_args(args, &vflags);
    let query = pos.join(" ");
    if query.trim().is_empty() {
        return Err("usage: atlas query <query>".to_string());
    }
    let repo = raw_repo_from_args(args, None);
    let (_root, graph) = load_repo_graph(&repo, has_flag(args, "--allow-home-root"))?;
    let max_nodes = parse_cli_usize_flag(flag_value(args, "--max-nodes"), "--max-nodes", 24)?;
    let max_chars = parse_cli_usize_flag(flag_value(args, "--max-chars"), "--max-chars", 12_000)?;
    let fuzzy = !has_flag(args, "--no-fuzzy");
    let filter = rust_filter_from_cli(args);
    let res = query_subgraph_filtered(&graph, &query, max_nodes, max_chars, fuzzy, &filter);
    println!("{}", res.to_json(&graph).to_json_pretty());
    Ok(())
}

fn cmd_path(args: &[String]) -> Result<(), String> {
    let vflags = ["--repo", "--project-root", "--max-depth"];
    reject_unknown_flags("path", args, &vflags, &["--allow-home-root", "--json"])?;
    let pos = positional_args(args, &vflags);
    if pos.len() < 2 {
        return Err("usage: atlas path <source> <target>".to_string());
    }
    let repo = raw_repo_from_args(args, None);
    let (_root, graph) = load_repo_graph(&repo, has_flag(args, "--allow-home-root"))?;
    let max_depth = parse_cli_usize_flag(flag_value(args, "--max-depth"), "--max-depth", 6)?;
    match shortest_path(&graph, &pos[0], &pos[1], max_depth) {
        Some(path) => println!("{}", path.to_json(&graph).to_json_pretty()),
        None => println!(
            "{}",
            JsonValue::object(vec![
                ("found", JsonValue::Bool(false)),
                ("source", JsonValue::Str(pos[0].clone())),
                ("target", JsonValue::Str(pos[1].clone())),
            ])
            .to_json_pretty()
        ),
    }
    Ok(())
}

fn cmd_explain(args: &[String]) -> Result<(), String> {
    let vflags = [
        "--repo",
        "--project-root",
        "--target-os",
        "--cfg-gate",
        "--decl-kind",
    ];
    reject_unknown_flags(
        "explain",
        args,
        &vflags,
        &[
            "--allow-home-root",
            "--include-tests",
            "--exclude-tests",
            "--json",
        ],
    )?;
    let pos = positional_args(args, &vflags);
    let query = pos.join(" ");
    if query.trim().is_empty() {
        return Err("usage: atlas explain <query>".to_string());
    }
    let repo = raw_repo_from_args(args, None);
    let (_root, graph) = load_repo_graph(&repo, has_flag(args, "--allow-home-root"))?;
    let filter = rust_filter_from_cli(args);
    let val = explain_concept_filtered(&graph, &query, &[], &filter);
    println!("{}", val.to_json_pretty());
    Ok(())
}

fn cmd_communities(args: &[String]) -> Result<(), String> {
    reject_unknown_flags(
        "communities",
        args,
        &["--repo", "--project-root", "--limit"],
        &["--allow-home-root", "--json"],
    )?;
    let repo = raw_repo_from_args(args, None);
    let (_root, graph) = load_repo_graph(&repo, has_flag(args, "--allow-home-root"))?;
    let limit = parse_cli_usize_flag(flag_value(args, "--limit"), "--limit", 50)?;

    if has_flag(args, "--json") {
        let items: Vec<JsonValue> = graph
            .communities
            .iter()
            .take(limit)
            .map(|c| {
                JsonValue::object(vec![
                    ("id", JsonValue::Int(c.id as i64)),
                    ("label", JsonValue::Str(c.label.clone())),
                    ("signature", JsonValue::Str(c.signature.clone())),
                    ("members", JsonValue::Int(c.members.len() as i64)),
                    ("cohesion", JsonValue::Float(c.cohesion)),
                    ("internal_edges", JsonValue::Int(c.internal_edges as i64)),
                    ("external_edges", JsonValue::Int(c.external_edges as i64)),
                ])
            })
            .collect();
        println!(
            "{}",
            JsonValue::object(vec![("communities", JsonValue::Array(items))]).to_json_pretty()
        );
    } else {
        for c in graph.communities.iter().take(limit) {
            println!(
                "#{} {} — {} members, cohesion {:.3}, in/out {}/{}",
                c.id,
                c.label,
                c.members.len(),
                c.cohesion,
                c.internal_edges,
                c.external_edges
            );
        }
    }
    Ok(())
}

fn cmd_god_nodes(args: &[String]) -> Result<(), String> {
    reject_unknown_flags(
        "god-nodes",
        args,
        &["--repo", "--project-root", "--limit"],
        &["--allow-home-root", "--json"],
    )?;
    let repo = raw_repo_from_args(args, None);
    let (_root, graph) = load_repo_graph(&repo, has_flag(args, "--allow-home-root"))?;
    let limit = parse_cli_usize_flag(flag_value(args, "--limit"), "--limit", 20)?;

    let mut nodes: Vec<usize> = graph
        .nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| n.is_god_node)
        .map(|(i, _)| i)
        .collect();
    nodes.sort_by(|&a, &b| {
        graph.nodes[b]
            .centrality
            .total_cmp(&graph.nodes[a].centrality)
            .then_with(|| graph.degree(b as u32).cmp(&graph.degree(a as u32)))
    });

    if has_flag(args, "--json") {
        let arr: Vec<JsonValue> = nodes
            .into_iter()
            .take(limit)
            .map(|idx| {
                let n = &graph.nodes[idx];
                JsonValue::object(vec![
                    ("canonical_id", JsonValue::Str(n.canonical_id.clone())),
                    ("label", JsonValue::Str(n.label.clone())),
                    ("kind", JsonValue::Str(n.kind.as_str().to_string())),
                    ("source_file", JsonValue::Str(n.source_file.clone())),
                    ("degree", JsonValue::Int(graph.degree(idx as u32) as i64)),
                    ("centrality", JsonValue::Float(n.centrality)),
                ])
            })
            .collect();
        println!(
            "{}",
            JsonValue::object(vec![("god_nodes", JsonValue::Array(arr))]).to_json_pretty()
        );
    } else {
        for idx in nodes.into_iter().take(limit) {
            let n = &graph.nodes[idx];
            println!(
                "{} [{}] deg={} cent={:.5} ({})",
                n.label,
                n.kind.as_str(),
                graph.degree(idx as u32),
                n.centrality,
                n.source_file
            );
        }
    }
    Ok(())
}

fn cmd_surprises(args: &[String]) -> Result<(), String> {
    reject_unknown_flags(
        "surprises",
        args,
        &["--repo", "--project-root", "--limit"],
        &["--allow-home-root", "--json"],
    )?;
    let repo = raw_repo_from_args(args, None);
    let (_root, graph) = load_repo_graph(&repo, has_flag(args, "--allow-home-root"))?;
    let limit = parse_cli_usize_flag(flag_value(args, "--limit"), "--limit", 20)?;
    let list = find_surprising_connections(&graph, limit);
    if has_flag(args, "--json") {
        let arr: Vec<JsonValue> = list
            .into_iter()
            .map(|s| {
                JsonValue::object(vec![
                    ("source", JsonValue::Str(s.src_canonical)),
                    ("relation", JsonValue::Str(s.relation)),
                    ("target", JsonValue::Str(s.tgt_canonical)),
                    ("score", JsonValue::Float(s.score)),
                    ("reason", JsonValue::Str(s.reason)),
                ])
            })
            .collect();
        println!(
            "{}",
            JsonValue::object(vec![("surprises", JsonValue::Array(arr))]).to_json_pretty()
        );
    } else {
        for s in list {
            println!(
                "[{:.2}] {} --{}--> {} ({})",
                s.score, s.src_canonical, s.relation, s.tgt_canonical, s.reason
            );
        }
    }
    Ok(())
}

fn cmd_questions(args: &[String]) -> Result<(), String> {
    reject_unknown_flags(
        "questions",
        args,
        &["--repo", "--project-root", "--limit"],
        &["--allow-home-root", "--json"],
    )?;
    let repo = raw_repo_from_args(args, None);
    let (_root, graph) = load_repo_graph(&repo, has_flag(args, "--allow-home-root"))?;
    let limit = parse_cli_usize_flag(flag_value(args, "--limit"), "--limit", 15)?;
    let list = generate_questions(&graph, limit);
    if has_flag(args, "--json") {
        let arr: Vec<JsonValue> = list
            .into_iter()
            .map(|q| {
                JsonValue::object(vec![
                    ("family", JsonValue::Str(q.family)),
                    ("question", JsonValue::Str(q.question)),
                    (
                        "anchor_nodes",
                        JsonValue::Array(q.anchor_nodes.into_iter().map(JsonValue::Str).collect()),
                    ),
                ])
            })
            .collect();
        println!(
            "{}",
            JsonValue::object(vec![("questions", JsonValue::Array(arr))]).to_json_pretty()
        );
    } else {
        for (i, q) in list.iter().enumerate() {
            println!("{}. [{}] {}", i + 1, q.family, q.question);
        }
    }
    Ok(())
}

fn cmd_cross_impact(args: &[String]) -> Result<(), String> {
    let vflags = [
        "--repo",
        "--project-root",
        "--max-hops",
        "--target-os",
        "--cfg-gate",
        "--decl-kind",
    ];
    reject_unknown_flags(
        "cross-impact",
        args,
        &vflags,
        &[
            "--allow-home-root",
            "--include-tests",
            "--exclude-tests",
            "--json",
        ],
    )?;
    let targets = positional_args(args, &vflags);
    if targets.is_empty() {
        return Err("usage: atlas cross-impact <target...>".to_string());
    }
    let repo = raw_repo_from_args(args, None);
    let (_root, graph) = load_repo_graph(&repo, has_flag(args, "--allow-home-root"))?;
    let max_hops = parse_cli_usize_flag(flag_value(args, "--max-hops"), "--max-hops", 3)?;
    let filter = rust_filter_from_cli(args);
    let out = try_cross_impact_filtered(&graph, &targets, max_hops, &filter)?;
    println!("{}", out.to_json_pretty());
    Ok(())
}

fn cmd_diff_impact(args: &[String]) -> Result<(), String> {
    let vflags = [
        "--repo",
        "--project-root",
        "--base",
        "--head",
        "--prev",
        "--target-os",
        "--cfg-gate",
        "--decl-kind",
    ];
    reject_unknown_flags(
        "diff-impact",
        args,
        &vflags,
        &[
            "--allow-home-root",
            "--include-tests",
            "--exclude-tests",
            "--json",
        ],
    )?;
    let repo = raw_repo_from_args(args, None);
    let base_ref = flag_value(args, "--base").unwrap_or_else(|| "HEAD~1".to_string());
    let head_ref = flag_value(args, "--head").unwrap_or_else(|| "HEAD".to_string());
    let (canonical, graph) = load_repo_graph(&repo, has_flag(args, "--allow-home-root"))?;
    let prev = flag_value(args, "--prev").and_then(|p| {
        let pb = PathBuf::from(p);
        crate::graph::load_atlas_bin(&pb)
            .or_else(|_| crate::graph::load_graph_json(&pb))
            .ok()
    });
    let filter = rust_filter_from_cli(args);
    let report = diff_impact_filtered(
        &graph,
        &canonical,
        &base_ref,
        &head_ref,
        prev.as_ref(),
        &filter,
    )?;
    println!("{}", report.to_json().to_json_pretty());
    Ok(())
}

fn cmd_global(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err("usage: atlas global build <repo...> | atlas global query <query>".to_string());
    };
    let rest = &args[1..];
    match sub {
        "build" => {
            reject_unknown_flags(
                "global build",
                rest,
                &["--out"],
                &["--allow-home-root", "--json"],
            )?;
            let repo_paths = positional_args(rest, &["--out"]);
            if repo_paths.is_empty() {
                return Err("usage: atlas global build <repo1> [repo2 ...]".to_string());
            }
            let allow_home = has_flag(rest, "--allow-home-root");
            let mut loaded: Vec<(String, AtlasGraph)> = Vec::new();
            for p in repo_paths {
                let pb = PathBuf::from(&p);
                let (canonical, graph) = load_repo_graph(&pb, allow_home)?;
                let name = canonical
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(&graph.repo_name)
                    .to_string();
                loaded.push((name, graph));
            }
            let refs: Vec<(&str, &AtlasGraph)> =
                loaded.iter().map(|(n, g)| (n.as_str(), g)).collect();
            let global = build_global_graph(&refs);
            let (default_bin, default_json) = default_global_graph_paths();
            let (bin_path, json_path) = match flag_value(rest, "--out") {
                Some(p) => {
                    let b = validate_cli_out_path(Path::new(&p))?;
                    let j = b.with_extension("json");
                    (b, j)
                }
                None => (default_bin, default_json),
            };
            save_global_graph(&global, &bin_path, Some(&json_path))?;
            let summary = JsonValue::object(vec![
                (
                    "bin_path",
                    JsonValue::Str(bin_path.to_string_lossy().into_owned()),
                ),
                ("repos", JsonValue::Int(loaded.len() as i64)),
                ("node_count", JsonValue::Int(global.node_count() as i64)),
                ("edge_count", JsonValue::Int(global.edge_count() as i64)),
            ]);
            println!("{}", summary.to_json_pretty());
            Ok(())
        }
        "query" => {
            reject_unknown_flags(
                "global query",
                rest,
                &["--repo-filter", "--limit", "--graph"],
                &["--json"],
            )?;
            let pos = positional_args(rest, &["--repo-filter", "--limit", "--graph"]);
            let q = pos.join(" ");
            if q.trim().is_empty() {
                return Err("usage: atlas global query <query>".to_string());
            }
            let repo_filter = flag_value(rest, "--repo-filter");
            let limit = parse_cli_usize_flag(flag_value(rest, "--limit"), "--limit", 25)?;
            let graph_path = match flag_value(rest, "--graph") {
                Some(p) => {
                    let pb = PathBuf::from(p);
                    validate_safe_file_path(&pb)?;
                    pb
                }
                None => default_global_graph_paths().0,
            };
            let gg = load_global_graph(&graph_path)?;
            let out = global_query(&gg, &q, repo_filter.as_deref(), limit);
            println!("{}", out.to_json_pretty());
            Ok(())
        }
        other => Err(format!(
            "unknown global subcommand '{other}' (expected build|query)"
        )),
    }
}

fn cmd_prs(args: &[String]) -> Result<(), String> {
    reject_unknown_flags(
        "prs",
        args,
        &["--input", "--repo", "--project-root"],
        &["--allow-home-root", "--json"],
    )?;
    let Some(input_path) = flag_value(args, "--input") else {
        return Err(
            "live GitHub PR fetching via `gh` was removed (Atlas is strictly local/offline); \
             pass `--input <prs.json>` to analyze local PR file lists"
                .to_string(),
        );
    };
    let repo = raw_repo_from_args(args, None);
    validate_safe_file_path(Path::new(&input_path))?;
    let raw = fs::read_to_string(&input_path).map_err(|e| format!("read {}: {e}", input_path))?;
    let parsed = JsonValue::parse(&raw).map_err(|e| format!("parse {}: {e}", input_path))?;
    let items = parsed
        .as_array()
        .ok_or_else(|| "prs input must be a JSON array of PR objects".to_string())?;
    let prs: Vec<PrFiles> = items
        .iter()
        .map(|item| PrFiles {
            number: item.get("number").and_then(JsonValue::as_u64).unwrap_or(0),
            title: item
                .get("title")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            author: item
                .get("author")
                .and_then(JsonValue::as_str)
                .unwrap_or("unknown")
                .to_string(),
            head_ref: item
                .get("head_ref")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            base_ref: item
                .get("base_ref")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            files: item
                .get("files")
                .and_then(JsonValue::as_array)
                .map(|fs| {
                    fs.iter()
                        .filter_map(JsonValue::as_str)
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default(),
        })
        .collect();
    let (_canonical, graph) = load_repo_graph(&repo, has_flag(args, "--allow-home-root"))?;
    let out = analyze_pr_conflicts(&graph, &prs);
    println!("{}", out.to_json_pretty());
    Ok(())
}

fn cmd_export(args: &[String]) -> Result<(), String> {
    reject_unknown_flags(
        "export",
        args,
        &["--format", "--repo", "--project-root", "--out"],
        &["--allow-home-root", "--json"],
    )?;
    let format = flag_value(args, "--format").unwrap_or_else(|| "all".to_string());
    let repo = raw_repo_from_args(args, None);
    let (canonical, graph) = load_repo_graph(&repo, has_flag(args, "--allow-home-root"))?;
    let out_dir = match flag_value(args, "--out") {
        Some(p) => validate_cli_out_path(Path::new(&p))?,
        None => resolve_atlas_dir(&canonical).join("exports"),
    };
    let written = run_export_format(&graph, &canonical, &out_dir, &format)?;
    if has_flag(args, "--json") {
        let payload = JsonValue::object(vec![
            ("format", JsonValue::Str(format)),
            ("out_dir", JsonValue::Str(plain_path_string(&out_dir))),
            ("file_count", JsonValue::Int(written.len() as i64)),
            (
                "files",
                JsonValue::Array(
                    written
                        .into_iter()
                        .map(|p| JsonValue::Str(plain_path_string(&p)))
                        .collect(),
                ),
            ),
        ]);
        println!("{}", payload.to_json_pretty());
    } else {
        println!(
            "Exported {} file(s) ({format}) into {}",
            written.len(),
            plain_path_string(&out_dir)
        );
    }
    Ok(())
}

fn cmd_hook(args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err("usage: atlas hook install|uninstall|status".to_string());
    };
    let rest = &args[1..];
    reject_unknown_flags(
        "hook",
        rest,
        &["--repo", "--project-root"],
        &["--allow-home-root", "--json"],
    )?;
    let repo = raw_repo_from_args(rest, None);
    let canonical = resolve_project_root(&repo, has_flag(rest, "--allow-home-root"))?;
    let status = match sub {
        "install" => install_hooks(&canonical)?,
        "uninstall" => uninstall_hooks(&canonical)?,
        "status" => hooks_status(&canonical),
        other => {
            return Err(format!(
                "unknown hook subcommand '{other}' (expected install|uninstall|status)"
            ));
        }
    };
    println!("{}", status.to_json().to_json_pretty());
    Ok(())
}

fn cmd_watch(args: &[String]) -> Result<(), String> {
    let vflags = [
        "--repo",
        "--project-root",
        "--out",
        "--debounce-ms",
        "--poll-ms",
        "--max-cycles",
    ];
    reject_unknown_flags(
        "watch",
        args,
        &vflags,
        &["--allow-home-root", "--exclude-hubs", "--force", "--json"],
    )?;
    let pos = positional_args(args, &vflags);
    let allow_home = has_flag(args, "--allow-home-root");
    let repo = raw_repo_from_args(args, pos.first());
    let canonical = resolve_dir_target(&repo, allow_home, "watch")?;
    let out_dir = match flag_value(args, "--out") {
        Some(p) => validate_cli_out_path(Path::new(&p))?,
        None => resolve_atlas_dir(&canonical),
    };
    let cfg = WatchConfig {
        debounce_ms: parse_cli_u64_flag(flag_value(args, "--debounce-ms"), "--debounce-ms", 400)?
            .min(MAX_WATCH_DEBOUNCE_MS),
        poll_interval_ms: parse_cli_u64_flag(flag_value(args, "--poll-ms"), "--poll-ms", 250)?
            .min(MAX_WATCH_POLL_MS),
        max_files: 10_000,
        exclude_hubs: has_flag(args, "--exclude-hubs"),
        force: has_flag(args, "--force"),
        max_cycles: parse_cli_opt_usize_flag(flag_value(args, "--max-cycles"), "--max-cycles")?,
    };
    let shutdown = Arc::new(AtomicBool::new(false));
    let report = watch_repo(&canonical, &out_dir, &cfg, shutdown)?;
    println!("{}", report.to_json().to_json_pretty());
    Ok(())
}

fn cmd_ready(args: &[String]) -> Result<i32, String> {
    reject_unknown_flags(
        "ready",
        args,
        &["--repo", "--project-root"],
        &["--allow-home-root", "--json"],
    )?;
    let repo = raw_repo_from_args(args, None);
    let allow_home = has_flag(args, "--allow-home-root");
    if has_flag(args, "--json") {
        let json = build_ready_json_with_options(&repo, allow_home);
        println!("{}", json.to_json_string());
        let is_error = json.get("health").and_then(JsonValue::as_str) == Some("ERROR");
        return Ok(if is_error { 1 } else { 0 });
    }
    let canonical = resolve_project_root(&repo, allow_home)?;
    let json = build_ready_json_for_canonical(&canonical);
    let ready = json
        .get("ready")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let health = json
        .get("health")
        .and_then(JsonValue::as_str)
        .unwrap_or("UNINDEXED");
    let stale = json
        .get("stale")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    println!("atlas ready={} health={} stale={}", ready, health, stale);
    Ok(if health == "ERROR" { 1 } else { 0 })
}

fn cmd_mcp(args: &[String]) -> Result<(), String> {
    reject_unknown_flags(
        "mcp",
        args,
        &["--repo", "--project-root", "--http"],
        &["--allow-home-root", "--readonly", "--read-only"],
    )?;
    let explicit_repo = flag_value(args, "--project-root").or_else(|| flag_value(args, "--repo"));
    let allow_home = has_flag(args, "--allow-home-root");
    let repo = match explicit_repo {
        Some(p) => resolve_project_root(Path::new(&p), allow_home)?,
        None => default_repo(),
    };
    let access = if has_flag(args, "--readonly") || has_flag(args, "--read-only") {
        Access::ReadOnly
    } else {
        Access::ReadWrite
    };
    let http_addr = flag_value(args, "--http");
    run_mcp_server_with_options(repo, access, http_addr, allow_home)
}

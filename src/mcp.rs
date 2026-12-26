//! Pure-std Model Context Protocol (MCP) server for Atlas (`atlas-mcp`).
//!
//! Exposes strictly **15 non-overlapping architectural tools** and **6 resources** via
//! `crate::velum::mcp::McpHandler`, enforcing the Mem-Harness zero-overlap guard
//! (`ATLAS_MEM_HARNESS_MODE=1` default-on), an 8-project LRU graph cache with linked-worktree
//! root resolution, and automatic `<stored-data>` fencing on all read outputs.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use crate::analytics::{find_surprising_connections, generate_questions};
use crate::build_jobs::{
    estimate_answer, estimate_build, read_build_state, BuildCoordinator, ReadBuildWaitOutcome,
    CHEAP_REBUILD_THRESHOLD_MS, DEFAULT_BUILD_WAIT_SECS, MAX_BUILD_WAIT_SECS,
};
use crate::cli::run_export_format;
use crate::detect::{plain_path_string, resolve_root_repo};
use crate::export_report::render_graph_report;
use crate::extract_structured::get_section;
use crate::global::{default_global_graph_paths, global_query, load_global_graph};
use crate::hooks::{
    check_behind_head, check_staleness, resolve_atlas_dir, BehindHeadInfo, ATLAS_BIN_NAME,
    ATLAS_JSON_NAME,
};
use crate::impact::{
    diff_impact, diff_impact_between_filtered, diff_impact_for_files_filtered,
    resolve_commit_range, try_cross_impact_filtered,
};
use crate::mcp_safety::{
    defang_json_stored_data, defang_json_value, defang_prompt_sentinels, fence_json_resource,
    fence_markdown_output, parse_mcp_opt_u64, parse_mcp_opt_usize, parse_mcp_u64, parse_mcp_usize,
    pretrim_json_strings_for_budget, sync_and_prune_truncated_json,
};
use crate::path_guards::validate_confined_out_dir;
use crate::project_root::{
    extract_mcp_allow_home, extract_mcp_optional_root, extract_mcp_raw_root,
    resolve_mcp_project_root, resolve_project_root,
};
use crate::query::{explain_concept_filtered, query_subgraph_indexed, shortest_path};
use crate::rust_precision::RustFilter;
use crate::types::AtlasGraph;
use crate::velum::compact::{
    shape_json_object, shape_text, CompactConfig, DEFAULT_MAX_BYTES as COMPACT_DEFAULT_BYTES,
};
use crate::velum::health::{indexing_progress_json, HealthState};
use crate::velum::http::{AuthLevel, HttpRequest, HttpResponse, HttpServer, ServerConfig};
use crate::velum::json::JsonValue;
use crate::velum::mcp::{
    handle_jsonrpc_line, serve_stdio, Access, ErrorClass, McpHandler, McpServerInfo, ResourceSpec,
    ToolAnnotations, ToolResult, ToolSpec,
};
use crate::velum::privacy::{redact, PrivacyMode};
use crate::warm::{DEFAULT_WAIT_MS, MAX_READ_WAIT_MS};
use crate::warm_cache::{CachedSnapshot, SnapshotKey, WarmGraphCache};

/// Maximum number of project graphs retained in the multi-project LRU cache.
pub const MAX_CACHED_PROJECTS: usize = 8;

/// Exact 15 non-overlapping MCP tools exposed by `atlas-mcp`.
pub const ATLAS_MCP_TOOL_NAMES: &[&str] = &[
    "atlas_build",
    "atlas_query_subgraph",
    "atlas_shortest_path",
    "atlas_explain_concept",
    "atlas_communities",
    "atlas_god_nodes",
    "atlas_surprises",
    "atlas_questions",
    "atlas_hyperedges",
    "atlas_get_section",
    "atlas_cross_impact",
    "atlas_diff_impact",
    "atlas_global_query",
    "atlas_export",
    "atlas_graph_stats",
];

/// Exact 6 MCP resources exposed by `atlas-mcp`.
pub const ATLAS_MCP_RESOURCE_URIS: &[&str] = &[
    "atlas://report",
    "atlas://stats",
    "atlas://god-nodes",
    "atlas://surprises",
    "atlas://audit",
    "atlas://questions",
];

/// Single-repo symbol/call/outline tools that belong strictly to `stele`/`wikifier`/`chisel`
/// and MUST NEVER be exposed by `atlas-mcp` under Mem-Harness zero-overlap policy.
pub const FORBIDDEN_OVERLAP_TOOLS: &[&str] = &[
    "def",
    "callers",
    "callees",
    "outline",
    "importers",
    "tests",
    "import_cycles",
    "affected",
    "atlas_def",
    "atlas_callers",
    "atlas_callees",
    "atlas_outline",
    "atlas_importers",
    "atlas_tests",
    "atlas_import_cycles",
    "atlas_affected",
];

/// Returns whether Mem-Harness zero-overlap mode is enabled (`ATLAS_MEM_HARNESS_MODE=1`, default `true`).
pub fn is_mem_harness_mode() -> bool {
    match std::env::var("ATLAS_MEM_HARNESS_MODE") {
        Ok(val) => !matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

/// Verifies that no tool in `tools` overlaps with forbidden single-repo `stele`/`wikifier`/`chisel` tools.
pub fn validate_zero_overlap(tools: &[ToolSpec]) -> Result<(), String> {
    for spec in tools {
        let lower = spec.name.to_ascii_lowercase();
        if FORBIDDEN_OVERLAP_TOOLS.contains(&lower.as_str()) {
            return Err(format!(
                "mem-harness zero-overlap violation: tool '{}' belongs to stele/wikifier/chisel",
                spec.name
            ));
        }
    }
    Ok(())
}

/// Pure-std MCP handler for Atlas.
pub struct AtlasMcpHandler {
    default_root: PathBuf,
    allow_home_root: bool,
    cache: Mutex<WarmGraphCache>,
    builds: BuildCoordinator,
    mem_harness_mode: bool,
    read_only: bool,
}

impl AtlasMcpHandler {
    /// Creates a read-write [`AtlasMcpHandler`] rooted at `default_root`.
    pub fn new(default_root: PathBuf) -> Self {
        Self::new_with_options(default_root, Access::ReadWrite, false)
    }

    /// Creates an [`AtlasMcpHandler`] rooted at `default_root` with explicit read-only / read-write mode.
    pub fn new_with_access(default_root: PathBuf, access: Access) -> Self {
        Self::new_with_options(default_root, access, false)
    }

    /// Creates an [`AtlasMcpHandler`] with explicit access policy and `allow_home_root` override.
    pub fn new_with_options(default_root: PathBuf, access: Access, allow_home_root: bool) -> Self {
        let resolved = resolve_project_root(&default_root, allow_home_root).unwrap_or(default_root);
        Self {
            default_root: resolved,
            allow_home_root,
            cache: Mutex::new(WarmGraphCache::new(MAX_CACHED_PROJECTS)),
            builds: BuildCoordinator::new(),
            mem_harness_mode: is_mem_harness_mode(),
            read_only: access == Access::ReadOnly,
        }
    }

    /// Creates a handler with an in-memory preloaded graph (handy for tests and embedded use).
    pub fn with_preloaded_graph(root: PathBuf, graph: AtlasGraph) -> Self {
        let handler = Self::new(root.clone());
        let resolved =
            resolve_project_root(&root, false).unwrap_or_else(|_| resolve_root_repo(&root));
        if let Ok(mut guard) = handler.cache.lock() {
            guard.insert_preloaded(resolved, graph);
        }
        handler
    }

    /// Returns the number of currently cached projects (bounded by `MAX_CACHED_PROJECTS = 8`).
    pub fn cached_project_count(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    /// Returns `(hits, misses)` for the `(path, mtime, len)` warm graph cache.
    pub fn warm_cache_stats(&self) -> (u64, u64) {
        self.cache.lock().map(|c| c.stats()).unwrap_or((0, 0))
    }

    fn resolve_project(&self, args: &JsonValue) -> Result<PathBuf, String> {
        resolve_mcp_project_root(args, &self.default_root, self.allow_home_root)
    }

    fn raw_project_path(&self, args: &JsonValue) -> PathBuf {
        extract_mcp_raw_root(args, &self.default_root)
    }

    fn load_snapshot_for_root(&self, canonical_root: &Path) -> Result<Arc<CachedSnapshot>, String> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| "internal cache lock poisoned".to_string())?;
        cache.get_or_load(canonical_root)
    }

    fn invalidate_cached_root(&self, canonical_root: &Path) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.invalidate(canonical_root);
        }
    }

    fn load_graph_for_root(&self, canonical_root: &Path) -> Result<Arc<AtlasGraph>, String> {
        self.load_snapshot_for_root(canonical_root)
            .map(|s| Arc::clone(&s.graph))
    }

    fn extract_wait_ms(args: &JsonValue) -> Result<u64, String> {
        Ok(parse_mcp_u64(args, "wait_ms", DEFAULT_WAIT_MS)?.min(MAX_READ_WAIT_MS))
    }

    fn extract_verbose(args: &JsonValue) -> bool {
        args.get("verbose")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false)
    }

    /// Loads the cached `(graph, search_index)` snapshot for `root`, refreshing inline if behind
    /// HEAD and cheap, or waiting up to `wait_ms` on a cold-start background build.
    ///
    /// Fails closed when an existing `atlas.bin`/`graph.json` artifact is corrupt/truncated
    /// (`AT-P2-6`) instead of silently overwriting it. If a cold-start build exceeds `wait_ms`,
    /// returns a structured non-error `velum::health::indexing_progress_json` payload.
    fn load_snapshot_for_tool(
        &self,
        root: &Path,
        wait_ms: u64,
    ) -> Result<(Arc<CachedSnapshot>, Option<BehindHeadInfo>), ToolResult> {
        let store = resolve_atlas_dir(root);
        let plain_root = plain_path_string(root);
        let plain_store = plain_path_string(&store);
        match self.load_snapshot_for_root(root) {
            Ok(snap) => {
                let behind = check_behind_head(root, &snap.graph);
                if let Some(info) = behind {
                    let on_disk =
                        store.join(ATLAS_BIN_NAME).exists() || store.join(ATLAS_JSON_NAME).exists();
                    let cheap = !self.read_only
                        && on_disk
                        && wait_ms > 0
                        && crate::build_jobs::last_build_duration_ms(&store)
                            .map(|ms| ms <= CHEAP_REBUILD_THRESHOLD_MS)
                            .unwrap_or_else(|| snap.graph.node_count() <= 2_500);
                    if cheap {
                        if let Ok(Some(_)) = self.builds.try_inline_rebuild(root, &store) {
                            self.invalidate_cached_root(root);
                            if let Ok(fresh) = self.load_snapshot_for_root(root) {
                                let still_behind = check_behind_head(root, &fresh.graph);
                                return Ok((fresh, still_behind));
                            }
                        }
                    }
                    return Ok((snap, Some(info)));
                }
                return Ok((snap, None));
            }
            Err(load_err) => {
                // Fail closed if an artifact exists on disk but failed decode/CRC/IO validation!
                if SnapshotKey::probe(&store).is_some() {
                    return Err(ToolResult::err(
                        ErrorClass::Internal,
                        format!(
                            "ERROR: corrupt graph store in {plain_store} ({load_err}); refusing to overwrite without force: true (call atlas_build with force: true or run `atlas build --force`)"
                        ),
                    ));
                }
            }
        }

        // No graph exists yet for this project.
        if self.read_only {
            return Err(ToolResult::err(
                ErrorClass::NotFound,
                format!(
                    "no graph for {plain_root} (store {plain_store}); this server is read-only: run `atlas build {plain_root}`"
                ),
            ));
        }

        // If the previous build failed and no build is running, surface the failure honestly.
        if let Some(st) = read_build_state(&store) {
            if st.state == "failed" {
                let err_line = st.error.as_deref().unwrap_or("unknown build error");
                return Err(ToolResult::err(
                    ErrorClass::Internal,
                    format!(
                        "the last build of {plain_root} failed: {err_line}. Call atlas_build to try again."
                    ),
                ));
            }
        }

        if let Some(child_count) = crate::warm::multi_project_container_count(root) {
            return Err(ToolResult::err(
                ErrorClass::InvalidParams,
                format!(
                    "project_root '{}' looks like a multi-project container ({child_count} child projects); pass a single child repository as project_root instead",
                    plain_root
                ),
            ));
        }

        let est = match estimate_build(root, 10_000) {
            Ok(e) => e,
            Err(e) => return Err(ToolResult::err(ErrorClass::InvalidParams, e)),
        };

        match self
            .builds
            .wait_for_read_ms(root, &store, est, wait_ms, false)
        {
            ReadBuildWaitOutcome::Completed => {
                self.invalidate_cached_root(root);
                match self.load_snapshot_for_root(root) {
                    Ok(snap) => Ok((snap, None)),
                    Err(e) => Err(ToolResult::err(ErrorClass::Internal, e)),
                }
            }
            ReadBuildWaitOutcome::StillIndexing { job_id, progress } => {
                let payload = indexing_progress_json("atlas", &job_id, &progress);
                Err(ToolResult::ok(payload.to_json_string()))
            }
            ReadBuildWaitOutcome::Failed(err) => Err(ToolResult::err(ErrorClass::Internal, err)),
        }
    }

    fn finish_read_json(
        mut val: JsonValue,
        behind: Option<BehindHeadInfo>,
        verbose: bool,
        budget: Option<usize>,
    ) -> ToolResult {
        if let Some(info) = behind {
            val.set_key(
                "behind_commits",
                match info.behind_commits {
                    Some(n) => JsonValue::Int(n),
                    None => JsonValue::Null,
                },
            );
            val.set_key("analysed_at", JsonValue::Str(info.analysed_at));
            val.set_key("analysed_commit", JsonValue::Str(info.analysed_commit));
        }
        defang_json_value(&mut val);
        let cfg = if verbose {
            CompactConfig::verbose()
        } else {
            CompactConfig::compact(budget.unwrap_or(COMPACT_DEFAULT_BYTES))
        };
        let pretrimmed = !cfg.verbose && pretrim_json_strings_for_budget(&mut val, cfg.max_bytes);
        let mut shaped = shape_json_object(val, &cfg);
        if pretrimmed && !shaped.truncated {
            shaped.value.set_key("truncated", JsonValue::Bool(true));
            shaped.value.set_key("truncated_count", JsonValue::Int(1));
            shaped
                .value
                .set_key("verbose_hint", JsonValue::Str(cfg.verbose_hint.clone()));
            let marked = shaped.value.to_json_string();
            if marked.len() <= cfg.max_bytes {
                shaped.serialized = marked;
                shaped.truncated = true;
            } else {
                shaped = shape_json_object(shaped.value, &cfg);
            }
        }
        if shaped.truncated {
            sync_and_prune_truncated_json(&mut shaped.value);
            let synced = shaped.value.to_json_string();
            if cfg.verbose || synced.len() <= cfg.max_bytes {
                shaped.serialized = synced;
            }
        }
        let safe_json = defang_json_stored_data(&shaped.serialized);
        ToolResult::ok_fenced(safe_json)
    }

    fn stats_json(&self, root: &Path, graph: &AtlasGraph) -> JsonValue {
        let bin_path = resolve_atlas_dir(root).join(ATLAS_BIN_NAME);
        let staleness = check_staleness(root, &bin_path);
        let health = if graph.node_count() == 0 {
            HealthState::ReadyEmpty
        } else {
            HealthState::Ready
        };
        let god_count = graph.nodes.iter().filter(|n| n.is_god_node).count();
        let mut by_lang: BTreeMap<String, i64> = BTreeMap::new();
        let mut by_kind: BTreeMap<String, i64> = BTreeMap::new();
        for n in &graph.nodes {
            *by_lang.entry(n.language.clone()).or_insert(0) += 1;
            *by_kind.entry(n.kind.as_str().to_string()).or_insert(0) += 1;
        }
        let ledger = JsonValue::Array(graph.tool_ledger.iter().map(|e| e.to_json()).collect());
        JsonValue::object(vec![
            ("health", JsonValue::Str(health.as_str().to_string())),
            ("repo_name", JsonValue::Str(graph.repo_name.clone())),
            ("root_repo", JsonValue::Str(plain_path_string(root))),
            (
                "schema_version",
                JsonValue::Int(graph.schema_version as i64),
            ),
            ("node_count", JsonValue::Int(graph.node_count() as i64)),
            ("edge_count", JsonValue::Int(graph.edge_count() as i64)),
            (
                "hyperedge_count",
                JsonValue::Int(graph.hyperedges.len() as i64),
            ),
            (
                "community_count",
                JsonValue::Int(graph.communities.len() as i64),
            ),
            ("god_node_count", JsonValue::Int(god_count as i64)),
            (
                "unresolved_call_count",
                JsonValue::Int(graph.unresolved_calls.len() as i64),
            ),
            ("built_at_ms", JsonValue::Int(graph.built_at_ms)),
            (
                "head_sha",
                match &graph.head_sha {
                    Some(s) => JsonValue::Str(s.clone()),
                    None => JsonValue::Null,
                },
            ),
            ("staleness", staleness.to_json()),
            ("mem_harness_mode", JsonValue::Bool(self.mem_harness_mode)),
            (
                "languages",
                JsonValue::Object(
                    by_lang
                        .into_iter()
                        .map(|(k, v)| (k, JsonValue::Int(v)))
                        .collect(),
                ),
            ),
            (
                "kinds",
                JsonValue::Object(
                    by_kind
                        .into_iter()
                        .map(|(k, v)| (k, JsonValue::Int(v)))
                        .collect(),
                ),
            ),
            ("tool_ledger", ledger),
        ])
    }

    fn god_nodes_json(graph: &AtlasGraph, limit: usize) -> JsonValue {
        let mut nodes: Vec<usize> = graph
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.is_god_node)
            .map(|(i, _)| i)
            .collect();
        if nodes.is_empty() {
            nodes = (0..graph.nodes.len()).collect();
        }
        nodes.sort_by(|&a, &b| {
            let na = &graph.nodes[a];
            let nb = &graph.nodes[b];
            nb.centrality
                .total_cmp(&na.centrality)
                .then_with(|| graph.degree(b as u32).cmp(&graph.degree(a as u32)))
                .then_with(|| na.canonical_id.cmp(&nb.canonical_id))
        });
        let items: Vec<JsonValue> = nodes
            .into_iter()
            .take(limit)
            .map(|idx| {
                let n = &graph.nodes[idx];
                JsonValue::object(vec![
                    ("id", JsonValue::Int(n.id as i64)),
                    ("canonical_id", JsonValue::Str(n.canonical_id.clone())),
                    ("label", JsonValue::Str(n.label.clone())),
                    ("kind", JsonValue::Str(n.kind.as_str().to_string())),
                    ("language", JsonValue::Str(n.language.clone())),
                    ("source_file", JsonValue::Str(n.source_file.clone())),
                    ("source_line", JsonValue::Int(n.source_line as i64)),
                    (
                        "community",
                        match n.community {
                            Some(c) => JsonValue::Int(c as i64),
                            None => JsonValue::Null,
                        },
                    ),
                    ("degree", JsonValue::Int(graph.degree(idx as u32) as i64)),
                    ("centrality", JsonValue::Float(n.centrality)),
                    ("is_god_node", JsonValue::Bool(n.is_god_node)),
                ])
            })
            .collect();
        JsonValue::object(vec![
            ("count", JsonValue::Int(items.len() as i64)),
            ("god_nodes", JsonValue::Array(items)),
        ])
    }

    fn surprises_json(graph: &AtlasGraph, limit: usize) -> JsonValue {
        let list = find_surprising_connections(graph, limit);
        let arr: Vec<JsonValue> = list
            .into_iter()
            .map(|s| {
                JsonValue::object(vec![
                    ("edge_id", JsonValue::Int(s.edge_id as i64)),
                    ("source", JsonValue::Str(s.src_canonical)),
                    ("relation", JsonValue::Str(s.relation)),
                    ("target", JsonValue::Str(s.tgt_canonical)),
                    ("score", JsonValue::Float(s.score)),
                    ("reason", JsonValue::Str(s.reason)),
                ])
            })
            .collect();
        JsonValue::object(vec![
            ("count", JsonValue::Int(arr.len() as i64)),
            ("surprises", JsonValue::Array(arr)),
        ])
    }

    fn questions_json(graph: &AtlasGraph, limit: usize) -> JsonValue {
        let list = generate_questions(graph, limit);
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
        JsonValue::object(vec![
            ("count", JsonValue::Int(arr.len() as i64)),
            ("questions", JsonValue::Array(arr)),
        ])
    }
}

fn schema_obj(props: Vec<(&str, JsonValue)>, required: &[&str]) -> JsonValue {
    let mut entries = vec![
        ("type", JsonValue::Str("object".to_string())),
        ("properties", JsonValue::object(props)),
    ];
    if !required.is_empty() {
        entries.push((
            "required",
            JsonValue::Array(
                required
                    .iter()
                    .map(|r| JsonValue::Str((*r).to_string()))
                    .collect(),
            ),
        ));
    }
    JsonValue::object(entries)
}

fn prop(ty: &str, desc: &str) -> JsonValue {
    JsonValue::object(vec![
        ("type", JsonValue::Str(ty.to_string())),
        ("description", JsonValue::Str(desc.to_string())),
    ])
}

fn prop_array_str(desc: &str) -> JsonValue {
    JsonValue::object(vec![
        ("type", JsonValue::Str("array".to_string())),
        ("description", JsonValue::Str(desc.to_string())),
        (
            "items",
            JsonValue::object(vec![("type", JsonValue::Str("string".to_string()))]),
        ),
    ])
}

fn with_common_props(
    mut props: Vec<(&'static str, JsonValue)>,
    include_wait: bool,
    include_rust_filters: bool,
) -> Vec<(&'static str, JsonValue)> {
    props.push((
        "project_root",
        prop(
            "string",
            "Optional git repository or project root (preferred; refuses $HOME unless allow_home_root is true).",
        ),
    ));
    props.push((
        "allow_home_root",
        prop(
            "boolean",
            "Explicit override allowing $HOME or a filesystem root as project_root (default false).",
        ),
    ));
    props.push((
        "verbose",
        prop(
            "boolean",
            "If true, return full unclipped output instead of compact <=2KB default.",
        ),
    ));
    if include_wait {
        props.push((
            "wait_ms",
            prop(
                "integer",
                "Bounded synchronous wait in ms for cold-start/incremental indexing (default 5000).",
            ),
        ));
    }
    if include_rust_filters {
        props.push((
            "include_tests",
            prop(
                "boolean",
                "Include #[cfg(test)] items/callers (default true; set false to exclude tests).",
            ),
        ));
        props.push((
            "exclude_tests",
            prop(
                "boolean",
                "Exclude #[cfg(test)] items/callers (default false).",
            ),
        ));
        props.push((
            "target_os",
            prop(
                "string",
                "Optional target OS filter (windows|unix|linux|macos) matching Rust #[cfg(...)] gates.",
            ),
        ));
        props.push((
            "cfg_gate",
            prop(
                "string",
                "Optional exact Rust #[cfg(...)] gate filter (e.g. windows, not(windows), unix).",
            ),
        ));
        props.push((
            "decl_kind",
            prop(
                "string",
                "Optional Rust declaration kind filter (definition|inherent_impl|trait_impl|trait_method).",
            ),
        ));
    }
    props
}

fn read_only_ann(title: &str) -> ToolAnnotations {
    ToolAnnotations {
        title: title.to_string(),
        read_only_hint: true,
        destructive_hint: false,
        idempotent_hint: true,
        open_world_hint: false,
    }
}

impl McpHandler for AtlasMcpHandler {
    fn server_info(&self) -> McpServerInfo {
        McpServerInfo {
            name: "atlas-mcp".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            instructions: "Atlas architectural & cross-modal knowledge graph MCP server. \
Provides 15 non-overlapping macro-architecture, Leiden community, centrality, cross-modal, \
cross-repo, and diff-audit tools (strictly disjoint from single-repo stele/wikifier/chisel tools)."
                .to_string(),
        }
    }

    fn tools(&self) -> Vec<ToolSpec> {
        let specs = vec![
            ToolSpec {
                name: "atlas_build".to_string(),
                description: "Call when no Atlas graph exists yet, when a build is running and you want to wait for it, or when you want to refresh the graph or estimate build cost (files, time, memory, disk) before starting.".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("project_dir", prop("string", "Optional checkout or worktree directory alias for project_root.")),
                            ("wait_seconds", prop("integer", "Seconds to wait for the build to finish before returning running status (default 20, max 600).")),
                            ("estimate_only", prop("boolean", "If true, return cost estimate without starting a build.")),
                            ("force", prop("boolean", "If true, save even when the new graph is much smaller than the previous one.")),
                        ],
                        false,
                        false,
                    ),
                    &[],
                ),
                annotations: ToolAnnotations {
                    title: "Build Atlas Knowledge Graph".to_string(),
                    read_only_hint: false,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            ToolSpec {
                name: "atlas_query_subgraph".to_string(),
                description: "Call when exploring how a feature, module, or concept connects across files and languages. Returns a compact subgraph of matching symbols and edges within max_chars.".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("query", prop("string", "Search terms, symbol name, or file name to explore.")),
                            ("project_dir", prop("string", "Optional repository or worktree path alias.")),
                            ("max_nodes", prop("integer", "Maximum nodes in returned subgraph (default 24).")),
                            ("max_chars", prop("integer", "Maximum compact JSON character budget (default 2048 compact, 12000 verbose).")),
                            ("fuzzy", prop("boolean", "Allow typo fallback when exact terms do not match (default true).")),
                        ],
                        true,
                        true,
                    ),
                    &["query"],
                ),
                annotations: read_only_ann("Query Architectural Subgraph"),
            },
            ToolSpec {
                name: "atlas_shortest_path".to_string(),
                description: "Call when tracing how two symbols, tables, or components connect through the graph. Returns the strongest short path and each hop's relation.".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("source", prop("string", "Starting symbol name or canonical ID.")),
                            ("target", prop("string", "Destination symbol name or canonical ID.")),
                            ("project_dir", prop("string", "Optional repository or worktree path alias.")),
                            ("max_depth", prop("integer", "Maximum hop depth (default 6).")),
                        ],
                        true,
                        false,
                    ),
                    &["source", "target"],
                ),
                annotations: read_only_ann("Shortest Architectural Path"),
            },
            ToolSpec {
                name: "atlas_explain_concept".to_string(),
                description: "Call when you need a single symbol's role, community, callers/callees, and links to SQL, infrastructure, or docs. Returns found:false when no symbol matches.".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("query", prop("string", "Symbol name or canonical ID to explain.")),
                            ("project_dir", prop("string", "Optional repository or worktree path alias.")),
                            ("attached_memories", prop_array_str("Optional note strings to attach to the explanation.")),
                        ],
                        true,
                        true,
                    ),
                    &["query"],
                ),
                annotations: read_only_ann("Explain Architectural Concept"),
            },
            ToolSpec {
                name: "atlas_communities".to_string(),
                description: "Call first to see the repository's high-level subsystem map before reading files. Lists clustered subsystems with distinct labels, member counts, and optional member drill-down.".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("project_dir", prop("string", "Optional repository or worktree path alias.")),
                            ("community_id", prop("integer", "Optional community ID to list its member symbols.")),
                            ("limit", prop("integer", "Maximum communities to return (default 50).")),
                        ],
                        true,
                        false,
                    ),
                    &[],
                ),
                annotations: read_only_ann("List Subsystems"),
            },
            ToolSpec {
                name: "atlas_god_nodes".to_string(),
                description: "Call to find the highest-coupling hubs and core bottlenecks before refactoring. Lists top code and file hubs ranked by degree, centrality, and cross-subsystem links.".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("project_dir", prop("string", "Optional repository or worktree path alias.")),
                            ("limit", prop("integer", "Maximum hubs to return (default 20).")),
                        ],
                        true,
                        false,
                    ),
                    &[],
                ),
                annotations: read_only_ann("List High-Coupling Hubs"),
            },
            ToolSpec {
                name: "atlas_surprises".to_string(),
                description: "Call during architecture review to surface unexpected cross-subsystem or cross-modal links (code to SQL, Terraform, COBOL, or ADRs).".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("project_dir", prop("string", "Optional repository or worktree path alias.")),
                            ("limit", prop("integer", "Maximum surprising links (default 20).")),
                        ],
                        true,
                        false,
                    ),
                    &[],
                ),
                annotations: read_only_ann("Surprising Connections"),
            },
            ToolSpec {
                name: "atlas_questions".to_string(),
                description: "Call when starting an unfamiliar repo audit to get concrete architectural questions about high-coupling hubs, cross-subsystem bridges, and cross-modal contracts.".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("project_dir", prop("string", "Optional repository or worktree path alias.")),
                            ("limit", prop("integer", "Maximum questions to return (default 15).")),
                        ],
                        true,
                        false,
                    ),
                    &[],
                ),
                annotations: read_only_ann("Suggested Architecture Questions"),
            },
            ToolSpec {
                name: "atlas_hyperedges".to_string(),
                description: "Call to inspect multi-entity group relationships (such as shared transactions or workflows linking three or more nodes).".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("project_dir", prop("string", "Optional repository or worktree path alias.")),
                            ("limit", prop("integer", "Maximum hyperedges to return (default 50).")),
                        ],
                        true,
                        false,
                    ),
                    &[],
                ),
                annotations: read_only_ann("List Hyperedges"),
            },
            ToolSpec {
                name: "atlas_get_section".to_string(),
                description: "Call when you need the body of one Markdown heading from a repository document without reading the whole file (confined to repo root and secret-redacted).".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("file", prop("string", "Relative path to Markdown file inside repository.")),
                            ("heading", prop("string", "Heading text to extract.")),
                            ("project_dir", prop("string", "Optional repository or worktree path alias.")),
                        ],
                        false,
                        false,
                    ),
                    &["file", "heading"],
                ),
                annotations: read_only_ann("Get Redacted Doc Section"),
            },
            ToolSpec {
                name: "atlas_cross_impact".to_string(),
                description: "Call before changing a shared table, interface, or cross-language contract to see downstream blast radius across code, SQL, Terraform, COBOL, and docs.".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("targets", prop_array_str("Target node canonical IDs or labels.")),
                            ("target", prop("string", "Single target node convenience alias.")),
                            ("max_hops", prop("integer", "Maximum traversal hops (default 3).")),
                            ("project_dir", prop("string", "Optional repository or worktree path alias.")),
                        ],
                        true,
                        true,
                    ),
                    &[],
                ),
                annotations: read_only_ann("Cross-Modal & Cross-Repo Impact"),
            },
            ToolSpec {
                name: "atlas_diff_impact".to_string(),
                description: "Call before committing or reviewing a branch to see which subsystems, hubs, and cross-modal dependencies a local git diff or file list touches.".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("base_ref", prop("string", "Git base ref (default HEAD~1).")),
                            ("head_ref", prop("string", "Git head ref (default HEAD).")),
                            ("files", prop_array_str("Optional explicit changed relative file paths.")),
                            ("project_dir", prop("string", "Optional repository or worktree path alias.")),
                        ],
                        true,
                        true,
                    ),
                    &[],
                ),
                annotations: read_only_ann("Local Git Diff Impact & Hub Audit"),
            },
            ToolSpec {
                name: "atlas_global_query".to_string(),
                description: "Call in multi-repo workspaces to search symbols and cross-repo links across all repositories in a built global graph.".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("query", prop("string", "Cross-repo concept or symbol query.")),
                            ("repo", prop("string", "Optional repository name filter.")),
                            ("limit", prop("integer", "Maximum results (default 25).")),
                            ("global_graph_path", prop("string", "Optional explicit global-graph.bin path.")),
                        ],
                        false,
                        false,
                    ),
                    &["query"],
                ),
                annotations: read_only_ann("Cross-Repo Global Graph Query"),
            },
            ToolSpec {
                name: "atlas_export".to_string(),
                description: "Call when you need to write graph artifacts to disk (report, html, gfy1, callflow, tree, wiki, obsidian, canvas, graphml, svg, cypher, or all).".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![
                            ("format", prop("string", "Export format: report|html|gfy1|callflow|tree|wiki|obsidian|canvas|graphml|svg|cypher|all.")),
                            ("out_dir", prop("string", "Optional relative output directory inside the repository (default .atlas/exports, or $ATLAS_DIR/exports when ATLAS_DIR is set).")),
                            ("project_dir", prop("string", "Optional repository path alias.")),
                        ],
                        false,
                        false,
                    ),
                    &["format"],
                ),
                annotations: ToolAnnotations {
                    title: "Export Atlas Artifacts".to_string(),
                    read_only_hint: false,
                    destructive_hint: false,
                    idempotent_hint: true,
                    open_world_hint: false,
                },
            },
            ToolSpec {
                name: "atlas_graph_stats".to_string(),
                description: "Call to check graph size, language/kind breakdown, unresolved call count, and whether the graph is stale relative to git HEAD.".to_string(),
                input_schema: schema_obj(
                    with_common_props(
                        vec![("project_dir", prop("string", "Optional repository or worktree path alias."))],
                        true,
                        false,
                    ),
                    &[],
                ),
                annotations: read_only_ann("Atlas Graph Stats & Freshness"),
            },
        ];

        debug_assert!(validate_zero_overlap(&specs).is_ok());
        specs
    }

    fn call_tool(&self, name: &str, args: &JsonValue) -> ToolResult {
        if self.mem_harness_mode
            && FORBIDDEN_OVERLAP_TOOLS.contains(&name.to_ascii_lowercase().as_str())
        {
            return ToolResult::err(
                ErrorClass::PolicyDenied,
                format!(
                    "tool '{name}' is blocked by ATLAS_MEM_HARNESS_MODE zero-overlap guard (use stele/wikifier/chisel)"
                ),
            );
        }

        let verbose = Self::extract_verbose(args);
        let wait_ms = match Self::extract_wait_ms(args) {
            Ok(ms) => ms,
            Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
        };

        // `atlas_global_query` only validates project_root if the caller explicitly passed one.
        if name == "atlas_global_query" {
            let explicit_root = match extract_mcp_optional_root(args) {
                Ok(opt) => opt,
                Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
            };
            if let Some(p) = explicit_root {
                let allow_home = extract_mcp_allow_home(args, self.allow_home_root);
                if let Err(e) = resolve_project_root(&p, allow_home) {
                    return ToolResult::err(ErrorClass::PolicyDenied, e);
                }
            }
            let Some(q) = args.get("query").and_then(JsonValue::as_str) else {
                return ToolResult::err(ErrorClass::InvalidParams, "missing 'query'");
            };
            let repo_filter = args.get("repo").and_then(JsonValue::as_str);
            let limit = match parse_mcp_usize(args, "limit", 25) {
                Ok(v) => v,
                Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
            };
            let global_path = match args.get("global_graph_path").and_then(JsonValue::as_str) {
                Some(p) if !p.trim().is_empty() => PathBuf::from(p.trim()),
                _ => default_global_graph_paths().0,
            };
            if let Err(e) = crate::project_root::validate_safe_file_path(&global_path) {
                return ToolResult::err(ErrorClass::PolicyDenied, e);
            }
            return match load_global_graph(&global_path) {
                Ok(gg) => {
                    let out = global_query(&gg, q, repo_filter, limit);
                    Self::finish_read_json(out, None, verbose, None)
                }
                Err(e) => ToolResult::err(ErrorClass::NotFound, e),
            };
        }

        let root = match self.resolve_project(args) {
            Ok(r) => r,
            Err(e) => {
                let class = if e.contains("must be a non-empty string") {
                    ErrorClass::InvalidParams
                } else {
                    ErrorClass::PolicyDenied
                };
                return ToolResult::err(class, e);
            }
        };

        match name {
            "atlas_build" => {
                if self.read_only {
                    return ToolResult::err(
                        ErrorClass::PolicyDenied,
                        "atlas_build is not permitted in read-only mode",
                    );
                }
                let raw_path = self.raw_project_path(args);
                if raw_path.is_file() {
                    return ToolResult::err(
                        ErrorClass::InvalidParams,
                        format!(
                            "'{}' is a file, not a directory: pass a repository or folder path",
                            raw_path.display()
                        ),
                    );
                }
                let wait_seconds =
                    match parse_mcp_u64(args, "wait_seconds", DEFAULT_BUILD_WAIT_SECS) {
                        Ok(v) => v.min(MAX_BUILD_WAIT_SECS),
                        Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                    };
                let estimate_only = args
                    .get("estimate_only")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let force = args
                    .get("force")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                if let Some(child_count) = crate::warm::multi_project_container_count(&root) {
                    return ToolResult::err(
                        ErrorClass::InvalidParams,
                        format!(
                            "project_root '{}' looks like a multi-project container ({child_count} child projects); pass a single child repository as project_root instead",
                            plain_path_string(&root)
                        ),
                    );
                }
                let est = match estimate_build(&root, 10_000) {
                    Ok(e) => e,
                    Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                };
                let store = resolve_atlas_dir(&root);
                if estimate_only {
                    let ans = estimate_answer(
                        &plain_path_string(&root),
                        &plain_path_string(&store),
                        &est,
                    );
                    return ToolResult::ok(ans.to_json_string());
                }
                let (ans, is_err) =
                    self.builds
                        .build_and_wait(&root, &store, est, wait_seconds, force);
                if !is_err {
                    self.invalidate_cached_root(&root);
                }
                let text = if verbose || is_err {
                    ans.to_json_string()
                } else {
                    shape_json_object(ans, &CompactConfig::default()).serialized
                };
                ToolResult {
                    text,
                    is_error: is_err,
                    fence_stored_data: false,
                }
            }
            "atlas_query_subgraph" => {
                let Some(q) = args.get("query").and_then(JsonValue::as_str) else {
                    return ToolResult::err(ErrorClass::InvalidParams, "missing 'query'");
                };
                let max_nodes = match parse_mcp_usize(args, "max_nodes", 24) {
                    Ok(v) => v,
                    Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                };
                let explicit_max_chars = match parse_mcp_opt_usize(args, "max_chars") {
                    Ok(v) => v,
                    Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                };
                let fuzzy = args
                    .get("fuzzy")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(true);
                let filter = RustFilter::from_mcp_args(args);
                match self.load_snapshot_for_tool(&root, wait_ms) {
                    Ok((snap, behind)) => {
                        let behind_overhead = behind.as_ref().map_or(0, |info| {
                            let commits_len =
                                info.behind_commits.map_or(4, |n| n.to_string().len());
                            64 + commits_len + info.analysed_at.len() + info.analysed_commit.len()
                        });
                        let (query_budget, compact_budget) = match explicit_max_chars {
                            Some(m) => {
                                let capped = if verbose {
                                    m
                                } else {
                                    m.min(COMPACT_DEFAULT_BYTES)
                                };
                                (capped.saturating_sub(behind_overhead), Some(capped))
                            }
                            None => (12_000usize.saturating_sub(behind_overhead), None),
                        };
                        let res = query_subgraph_indexed(
                            &snap.graph,
                            &snap.search_index,
                            q,
                            max_nodes,
                            query_budget,
                            fuzzy,
                            &filter,
                        );
                        Self::finish_read_json(
                            res.to_json(&snap.graph),
                            behind,
                            verbose,
                            compact_budget,
                        )
                    }
                    Err(res) => res,
                }
            }
            "atlas_shortest_path" => {
                let Some(src) = args.get("source").and_then(JsonValue::as_str) else {
                    return ToolResult::err(ErrorClass::InvalidParams, "missing 'source'");
                };
                let Some(tgt) = args.get("target").and_then(JsonValue::as_str) else {
                    return ToolResult::err(ErrorClass::InvalidParams, "missing 'target'");
                };
                let max_depth = match parse_mcp_usize(args, "max_depth", 6) {
                    Ok(v) => v,
                    Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                };
                match self.load_snapshot_for_tool(&root, wait_ms) {
                    Ok((snap, behind)) => match shortest_path(&snap.graph, src, tgt, max_depth) {
                        Some(p) => {
                            Self::finish_read_json(p.to_json(&snap.graph), behind, verbose, None)
                        }
                        None => Self::finish_read_json(
                            JsonValue::object(vec![
                                ("found", JsonValue::Bool(false)),
                                ("source", JsonValue::Str(src.to_string())),
                                ("target", JsonValue::Str(tgt.to_string())),
                            ]),
                            behind,
                            verbose,
                            None,
                        ),
                    },
                    Err(res) => res,
                }
            }
            "atlas_explain_concept" => {
                let Some(q) = args.get("query").and_then(JsonValue::as_str) else {
                    return ToolResult::err(ErrorClass::InvalidParams, "missing 'query'");
                };
                let memories: Vec<String> = args
                    .get("attached_memories")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(JsonValue::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                let filter = RustFilter::from_mcp_args(args);
                match self.load_snapshot_for_tool(&root, wait_ms) {
                    Ok((snap, behind)) => {
                        let out = explain_concept_filtered(&snap.graph, q, &memories, &filter);
                        Self::finish_read_json(out, behind, verbose, None)
                    }
                    Err(res) => res,
                }
            }
            "atlas_communities" => {
                let limit = match parse_mcp_usize(args, "limit", 50) {
                    Ok(v) => v,
                    Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                };
                let filter_id = match parse_mcp_opt_u64(args, "community_id") {
                    Ok(v) => v,
                    Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                };
                match self.load_snapshot_for_tool(&root, wait_ms) {
                    Ok((snap, behind)) => {
                        let g = &snap.graph;
                        let items: Vec<JsonValue> = g
                            .communities
                            .iter()
                            .filter(|c| filter_id.map(|fid| c.id as u64 == fid).unwrap_or(true))
                            .take(limit)
                            .map(|c| {
                                let members: Vec<JsonValue> = if filter_id.is_some() {
                                    c.members
                                        .iter()
                                        .filter_map(|&mid| g.nodes.get(mid as usize))
                                        .map(|n| JsonValue::Str(n.canonical_id.clone()))
                                        .collect()
                                } else {
                                    Vec::new()
                                };
                                let mut entries = vec![
                                    ("id", JsonValue::Int(c.id as i64)),
                                    ("label", JsonValue::Str(c.label.clone())),
                                    ("signature", JsonValue::Str(c.signature.clone())),
                                    ("member_count", JsonValue::Int(c.members.len() as i64)),
                                    ("cohesion", JsonValue::Float(c.cohesion)),
                                    ("internal_edges", JsonValue::Int(c.internal_edges as i64)),
                                    ("external_edges", JsonValue::Int(c.external_edges as i64)),
                                ];
                                if filter_id.is_some() {
                                    entries.push(("members", JsonValue::Array(members)));
                                }
                                JsonValue::object(entries)
                            })
                            .collect();
                        let val = JsonValue::object(vec![
                            ("count", JsonValue::Int(items.len() as i64)),
                            ("communities", JsonValue::Array(items)),
                        ]);
                        Self::finish_read_json(val, behind, verbose, None)
                    }
                    Err(res) => res,
                }
            }
            "atlas_god_nodes" => {
                let limit = match parse_mcp_usize(args, "limit", 20) {
                    Ok(v) => v,
                    Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                };
                match self.load_snapshot_for_tool(&root, wait_ms) {
                    Ok((snap, behind)) => Self::finish_read_json(
                        Self::god_nodes_json(&snap.graph, limit),
                        behind,
                        verbose,
                        None,
                    ),
                    Err(res) => res,
                }
            }
            "atlas_surprises" => {
                let limit = match parse_mcp_usize(args, "limit", 20) {
                    Ok(v) => v,
                    Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                };
                match self.load_snapshot_for_tool(&root, wait_ms) {
                    Ok((snap, behind)) => Self::finish_read_json(
                        Self::surprises_json(&snap.graph, limit),
                        behind,
                        verbose,
                        None,
                    ),
                    Err(res) => res,
                }
            }
            "atlas_questions" => {
                let limit = match parse_mcp_usize(args, "limit", 15) {
                    Ok(v) => v,
                    Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                };
                match self.load_snapshot_for_tool(&root, wait_ms) {
                    Ok((snap, behind)) => Self::finish_read_json(
                        Self::questions_json(&snap.graph, limit),
                        behind,
                        verbose,
                        None,
                    ),
                    Err(res) => res,
                }
            }
            "atlas_hyperedges" => {
                let limit = match parse_mcp_usize(args, "limit", 50) {
                    Ok(v) => v,
                    Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                };
                match self.load_snapshot_for_tool(&root, wait_ms) {
                    Ok((snap, behind)) => {
                        let g = &snap.graph;
                        let items: Vec<JsonValue> = g
                            .hyperedges
                            .iter()
                            .take(limit)
                            .map(|h| {
                                let members: Vec<JsonValue> = h
                                    .node_ids
                                    .iter()
                                    .filter_map(|&id| g.nodes.get(id as usize))
                                    .map(|n| JsonValue::Str(n.canonical_id.clone()))
                                    .collect();
                                JsonValue::object(vec![
                                    ("id", JsonValue::Str(h.id.clone())),
                                    ("label", JsonValue::Str(h.label.clone())),
                                    ("relation", JsonValue::Str(h.relation.clone())),
                                    (
                                        "confidence",
                                        JsonValue::Str(h.confidence.as_str().to_string()),
                                    ),
                                    ("members", JsonValue::Array(members)),
                                ])
                            })
                            .collect();
                        let val = JsonValue::object(vec![
                            ("count", JsonValue::Int(items.len() as i64)),
                            ("hyperedges", JsonValue::Array(items)),
                        ]);
                        Self::finish_read_json(val, behind, verbose, None)
                    }
                    Err(res) => res,
                }
            }
            "atlas_get_section" => {
                let Some(file) = args.get("file").and_then(JsonValue::as_str) else {
                    return ToolResult::err(ErrorClass::InvalidParams, "missing 'file'");
                };
                let Some(heading) = args.get("heading").and_then(JsonValue::as_str) else {
                    return ToolResult::err(ErrorClass::InvalidParams, "missing 'heading'");
                };
                match get_section(&root, file, heading) {
                    Ok(sec) => {
                        let redacted = redact(&sec, PrivacyMode::Redact)
                            .map(|r| r.text)
                            .unwrap_or(sec);
                        let defanged = defang_prompt_sentinels(&redacted);
                        let cfg = if verbose {
                            CompactConfig::verbose()
                        } else {
                            CompactConfig::default()
                        };
                        let shaped = shape_text(&defanged, &cfg);
                        ToolResult::ok_fenced(shaped.text)
                    }
                    Err(e) => {
                        let low = e.to_ascii_lowercase();
                        let class = if low.contains("policy denied")
                            || low.contains("sensitive")
                            || low.contains("protected")
                            || low.contains("unsafe")
                            || low.contains("device")
                            || low.contains("only documentation")
                            || low.contains("exceeds maximum")
                            || low.contains("escape")
                            || low.contains("symlink")
                            || low.contains("traversal")
                            || low.contains("absolute")
                            || low.contains("ads")
                        {
                            ErrorClass::PolicyDenied
                        } else {
                            ErrorClass::NotFound
                        };
                        ToolResult::err(class, e)
                    }
                }
            }
            "atlas_cross_impact" => {
                let mut targets: Vec<String> = args
                    .get("targets")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(JsonValue::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some(single) = args.get("target").and_then(JsonValue::as_str) {
                    if !single.trim().is_empty() {
                        targets.push(single.trim().to_string());
                    }
                }
                if targets.is_empty() {
                    return ToolResult::err(
                        ErrorClass::InvalidParams,
                        "missing 'targets' or 'target'",
                    );
                }
                let max_hops = match parse_mcp_usize(args, "max_hops", 3) {
                    Ok(v) => v,
                    Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                };
                let filter = RustFilter::from_mcp_args(args);
                match self.load_snapshot_for_tool(&root, wait_ms) {
                    Ok((snap, behind)) => {
                        match try_cross_impact_filtered(&snap.graph, &targets, max_hops, &filter) {
                            Ok(val) => Self::finish_read_json(val, behind, verbose, None),
                            Err(e) => ToolResult::err(ErrorClass::NotFound, e),
                        }
                    }
                    Err(res) => res,
                }
            }
            "atlas_diff_impact" => {
                let base_ref = args
                    .get("base_ref")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("HEAD~1");
                let head_ref = args
                    .get("head_ref")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("HEAD");
                let explicit_files: Option<Vec<String>> =
                    args.get("files").and_then(JsonValue::as_array).map(|arr| {
                        arr.iter()
                            .filter_map(JsonValue::as_str)
                            .map(String::from)
                            .collect()
                    });
                let filter = RustFilter::from_mcp_args(args);

                if explicit_files.is_none() {
                    if let Err(e) = resolve_commit_range(&root, base_ref, head_ref) {
                        return ToolResult::err(ErrorClass::InvalidParams, e);
                    }
                }

                match self.load_snapshot_for_tool(&root, wait_ms) {
                    Ok((snap, behind)) => {
                        if let Some(files) = explicit_files {
                            let rep = diff_impact_for_files_filtered(
                                &snap.graph,
                                base_ref,
                                head_ref,
                                &files,
                                None,
                                &filter,
                            );
                            Self::finish_read_json(rep.to_json(), behind, verbose, None)
                        } else {
                            let range = match resolve_commit_range(&root, base_ref, head_ref) {
                                Ok(range) => range,
                                Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                            };
                            match diff_impact_between_filtered(
                                &snap.graph,
                                &root,
                                &range,
                                None,
                                &filter,
                            ) {
                                Ok(rep) => {
                                    Self::finish_read_json(rep.to_json(), behind, verbose, None)
                                }
                                Err(e) => ToolResult::err(ErrorClass::Internal, e),
                            }
                        }
                    }
                    Err(res) => res,
                }
            }
            "atlas_export" => {
                if self.read_only {
                    return ToolResult::err(
                        ErrorClass::PolicyDenied,
                        "atlas_export is not permitted in read-only mode",
                    );
                }
                let Some(format) = args.get("format").and_then(JsonValue::as_str) else {
                    return ToolResult::err(ErrorClass::InvalidParams, "missing 'format'");
                };
                let out_dir = match args.get("out_dir") {
                    None | Some(JsonValue::Null) => resolve_atlas_dir(&root).join("exports"),
                    Some(v) => {
                        let Some(rel) = v.as_str() else {
                            return ToolResult::err(
                                ErrorClass::InvalidParams,
                                "'out_dir' must be a relative path string",
                            );
                        };
                        if rel.trim().is_empty() {
                            resolve_atlas_dir(&root).join("exports")
                        } else {
                            match validate_confined_out_dir(&root, rel) {
                                Ok(dir) => dir,
                                Err(e) => return ToolResult::err(ErrorClass::PolicyDenied, e),
                            }
                        }
                    }
                };
                match self.load_graph_for_root(&root) {
                    Ok(g) => match run_export_format(&g, &root, &out_dir, format) {
                        Ok(written) => {
                            let payload = JsonValue::object(vec![
                                ("format", JsonValue::Str(format.to_string())),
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
                            if verbose {
                                ToolResult::ok(payload.to_json_pretty())
                            } else {
                                ToolResult::ok(
                                    shape_json_object(payload, &CompactConfig::default())
                                        .serialized,
                                )
                            }
                        }
                        Err(e) => ToolResult::err(ErrorClass::InvalidParams, e),
                    },
                    Err(e) => ToolResult::err(ErrorClass::NotFound, e),
                }
            }
            "atlas_graph_stats" => match self.load_snapshot_for_tool(&root, wait_ms) {
                Ok((snap, behind)) => Self::finish_read_json(
                    self.stats_json(&root, &snap.graph),
                    behind,
                    verbose,
                    None,
                ),
                Err(res) => res,
            },
            _ => ToolResult::err(ErrorClass::NotFound, format!("unknown tool: {name}")),
        }
    }

    fn resources(&self) -> Vec<ResourceSpec> {
        vec![
            ResourceSpec {
                uri: "atlas://report".to_string(),
                name: "Atlas Architecture Report".to_string(),
                description: "14-section executive architecture report (GRAPH_REPORT.md)."
                    .to_string(),
                mime_type: "text/markdown".to_string(),
            },
            ResourceSpec {
                uri: "atlas://stats".to_string(),
                name: "Atlas Graph Statistics".to_string(),
                description: "Graph metrics, modality counts, staleness status, and tool ledger."
                    .to_string(),
                mime_type: "application/json".to_string(),
            },
            ResourceSpec {
                uri: "atlas://god-nodes".to_string(),
                name: "Atlas God Nodes".to_string(),
                description: "High-centrality hub and bridge nodes across communities.".to_string(),
                mime_type: "application/json".to_string(),
            },
            ResourceSpec {
                uri: "atlas://surprises".to_string(),
                name: "Atlas Surprising Connections".to_string(),
                description: "Unexpected cross-community and cross-modal bridges.".to_string(),
                mime_type: "application/json".to_string(),
            },
            ResourceSpec {
                uri: "atlas://audit".to_string(),
                name: "Atlas Architecture Audit".to_string(),
                description:
                    "Local git diff impact, God-Node growth, confidence, and unresolved call audit."
                        .to_string(),
                mime_type: "application/json".to_string(),
            },
            ResourceSpec {
                uri: "atlas://questions".to_string(),
                name: "Atlas Suggested Questions".to_string(),
                description: "5-family round-robin architectural review questions.".to_string(),
                mime_type: "application/json".to_string(),
            },
        ]
    }

    fn read_resource(&self, uri: &str) -> Result<String, (ErrorClass, String)> {
        let root = resolve_project_root(&self.default_root, self.allow_home_root)
            .map_err(|e| (ErrorClass::PolicyDenied, e))?;
        let store = resolve_atlas_dir(&root);
        let g = self.load_graph_for_root(&root).map_err(|e| {
            if SnapshotKey::probe(&store).is_some() {
                (
                    ErrorClass::Internal,
                    format!("ERROR: corrupt graph store: {e}"),
                )
            } else {
                (ErrorClass::NotFound, e)
            }
        })?;

        match uri {
            "atlas://report" => {
                let surprises = find_surprising_connections(&g, 20);
                let questions = generate_questions(&g, 15);
                let bin = resolve_atlas_dir(&root).join(ATLAS_BIN_NAME);
                let stale = check_staleness(&root, &bin);
                let raw =
                    render_graph_report(&g, &surprises, &questions, None, Some(&stale.reason));
                Ok(fence_markdown_output(&raw))
            }
            "atlas://stats" => Ok(fence_json_resource(self.stats_json(&root, &g))),
            "atlas://god-nodes" => Ok(fence_json_resource(Self::god_nodes_json(&g, 25))),
            "atlas://surprises" => Ok(fence_json_resource(Self::surprises_json(&g, 25))),
            "atlas://audit" => {
                let diff_json = match diff_impact(&g, &root, "HEAD~1", "HEAD", None) {
                    Ok(rep) => rep.to_json(),
                    Err(msg) => JsonValue::object(vec![("note", JsonValue::Str(msg))]),
                };
                let audit = JsonValue::object(vec![
                    ("repo", JsonValue::Str(g.repo_name.clone())),
                    ("god_nodes", Self::god_nodes_json(&g, 15)),
                    ("diff_impact", diff_json),
                    (
                        "unresolved_calls",
                        JsonValue::Int(g.unresolved_calls.len() as i64),
                    ),
                ]);
                Ok(fence_json_resource(audit))
            }
            "atlas://questions" => Ok(fence_json_resource(Self::questions_json(&g, 20))),
            _ => Err((ErrorClass::NotFound, format!("unknown resource uri: {uri}"))),
        }
    }
}

/// Runs the `atlas-mcp` server over stdio (default) or HTTP (`--http <addr>`).
pub fn run_mcp_server(
    repo_root: PathBuf,
    access: Access,
    http_addr: Option<String>,
) -> Result<(), String> {
    run_mcp_server_with_options(repo_root, access, http_addr, false)
}

/// Runs the `atlas-mcp` server with explicit `allow_home_root` override.
pub fn run_mcp_server_with_options(
    repo_root: PathBuf,
    access: Access,
    http_addr: Option<String>,
    allow_home_root: bool,
) -> Result<(), String> {
    let handler = Arc::new(AtlasMcpHandler::new_with_options(
        repo_root,
        access,
        allow_home_root,
    ));
    validate_zero_overlap(&handler.tools())?;

    if let Some(addr) = http_addr {
        let cfg = ServerConfig {
            bind_addr: addr,
            max_threads: 16,
            max_body_bytes: 4 * 1024 * 1024,
            host_guard: true,
            ..ServerConfig::default()
        };
        let server = HttpServer::bind(cfg).map_err(|e| format!("bind HTTP MCP server: {e}"))?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let h = Arc::clone(&handler);
        let route_handler = Arc::new(move |req: &HttpRequest, _auth: AuthLevel| -> HttpResponse {
            if req.method == "GET" && req.path == "/health" {
                let body = JsonValue::object(vec![
                    ("ok", JsonValue::Bool(true)),
                    ("server", JsonValue::Str("atlas-mcp".to_string())),
                    ("tools", JsonValue::Int(ATLAS_MCP_TOOL_NAMES.len() as i64)),
                    (
                        "resources",
                        JsonValue::Int(ATLAS_MCP_RESOURCE_URIS.len() as i64),
                    ),
                ]);
                return HttpResponse::json(200, &body);
            }
            if req.method == "POST" && (req.path == "/mcp" || req.path == "/") {
                let line = match std::str::from_utf8(&req.body) {
                    Ok(s) => s,
                    Err(_) => {
                        return HttpResponse::error_json(400, "invalid_utf8", "body must be UTF-8");
                    }
                };
                match handle_jsonrpc_line(h.as_ref(), access, line) {
                    Some(resp_json) => match JsonValue::parse(&resp_json) {
                        Ok(val) => HttpResponse::json(200, &val),
                        Err(_) => HttpResponse::text(200, &resp_json),
                    },
                    None => HttpResponse {
                        status: 204,
                        reason: "No Content",
                        headers: Vec::new(),
                        body: Vec::new(),
                    },
                }
            } else {
                HttpResponse::error_json(404, "not_found", "expected POST /mcp or GET /health")
            }
        });
        server
            .serve(shutdown, route_handler)
            .map_err(|e| format!("serve HTTP MCP: {e}"))
    } else {
        serve_stdio(handler.as_ref(), access).map_err(|e| format!("serve stdio MCP: {e}"))
    }
}

/// Entrypoint used by `src/bin/atlas_mcp.rs`.
pub fn run_mcp_cli(args: &[String]) -> i32 {
    let mut repo_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut explicit_repo = false;
    let mut allow_home_root = false;
    let mut access = Access::ReadWrite;
    let mut http_addr: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" | "--root" | "--project-root" if i + 1 < args.len() => {
                repo_root = PathBuf::from(&args[i + 1]);
                explicit_repo = true;
                i += 2;
            }
            "--allow-home-root" => {
                allow_home_root = true;
                i += 1;
            }
            "--readonly" | "--read-only" => {
                access = Access::ReadOnly;
                i += 1;
            }
            "--http" if i + 1 < args.len() => {
                http_addr = Some(args[i + 1].clone());
                i += 2;
            }
            "--version" | "-V" => {
                println!("atlas-mcp {}", env!("CARGO_PKG_VERSION"));
                return 0;
            }
            "--help" | "-h" => {
                println!(
                    "atlas-mcp {}\n\nUsage: atlas-mcp [--project-root <path>] [--repo <path>] [--allow-home-root] [--readonly] [--http <addr>]",
                    env!("CARGO_PKG_VERSION")
                );
                return 0;
            }
            other => {
                eprintln!("atlas-mcp: unknown argument: {other}");
                return 2;
            }
        }
    }

    if explicit_repo {
        if let Err(e) = resolve_project_root(&repo_root, allow_home_root) {
            eprintln!("atlas-mcp error: {e}");
            return 1;
        }
    }

    match run_mcp_server_with_options(repo_root, access, http_addr, allow_home_root) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("atlas-mcp error: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AtlasNode, Confidence, NodeKind};

    #[test]
    fn exposes_exact_15_non_overlapping_tools_and_6_resources() {
        let mut g = AtlasGraph::new("mcp-test");
        g.nodes.push(AtlasNode {
            id: 0,
            canonical_id: "src/main.rs::main".into(),
            label: "main".into(),
            kind: NodeKind::Function,
            language: "rust".into(),
            source_file: "src/main.rs".into(),
            source_line: 1,
            repo: "mcp-test".into(),
            community: Some(0),
            centrality: 0.5,
            is_god_node: true,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        });
        g.rebuild_csr();

        let tmp = std::env::temp_dir().join("atlas-mcp-unit");
        let handler = AtlasMcpHandler::with_preloaded_graph(tmp, g);

        let tools = handler.tools();
        assert_eq!(tools.len(), 15);
        assert!(validate_zero_overlap(&tools).is_ok());

        for expected in ATLAS_MCP_TOOL_NAMES {
            assert!(
                tools.iter().any(|t| t.name == *expected),
                "missing expected tool {expected}"
            );
        }
        for forbidden in FORBIDDEN_OVERLAP_TOOLS {
            assert!(
                !tools.iter().any(|t| t.name == *forbidden),
                "forbidden overlapping tool exposed: {forbidden}"
            );
        }

        let resources = handler.resources();
        assert_eq!(resources.len(), 6);
        for uri in ATLAS_MCP_RESOURCE_URIS {
            assert!(resources.iter().any(|r| r.uri == *uri));
            let content = handler.read_resource(uri).expect("read resource");
            assert!(content.starts_with("<stored-data>\n"));
            assert!(content.ends_with("\n</stored-data>"));
        }

        let stats_resp = handle_jsonrpc_line(
            &handler,
            Access::ReadOnly,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"atlas_graph_stats","arguments":{}}}"#,
        )
        .unwrap();
        assert!(stats_resp.contains("<stored-data>"));
        assert!(stats_resp.contains("mcp-test"));
    }

    #[test]
    fn existing_read_tool_descriptions_say_when_to_call_and_arrays_have_items() {
        let handler = AtlasMcpHandler::with_preloaded_graph(
            std::env::temp_dir().join("atlas-mcp-schema-unit"),
            AtlasGraph::new("schema-test"),
        );
        let tools = handler.tools();
        for tool in &tools {
            assert!(
                tool.description.starts_with("Call "),
                "tool {} description should explain when to call it: {}",
                tool.name,
                tool.description
            );
            if let Some(props) = tool
                .input_schema
                .get("properties")
                .and_then(JsonValue::as_object)
            {
                for (pname, pschema) in props {
                    if pschema.get("type").and_then(JsonValue::as_str) == Some("array") {
                        assert!(
                            pschema.get("items").is_some(),
                            "tool {} array param `{pname}` must declare `items`",
                            tool.name
                        );
                    }
                }
            }
        }
    }
}

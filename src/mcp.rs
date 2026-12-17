//! Pure-std Model Context Protocol (MCP) server for Atlas (`atlas-mcp`).
//!
//! Exposes strictly **15 non-overlapping architectural tools** and **6 resources** via
//! `crate::velum::mcp::McpHandler`, enforcing the Mem-Harness zero-overlap guard
//! (`ATLAS_MEM_HARNESS_MODE=1` default-on), an 8-project LRU graph cache with linked-worktree
//! root resolution, and automatic `<stored-data>` fencing on all read outputs.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use crate::analytics::{find_surprising_connections, generate_questions};
use crate::build_jobs::{
    estimate_answer, estimate_build, format_duration_human, is_build_lock_active,
    last_build_duration_ms, read_build_state, BuildCoordinator, StartOutcome,
    CHEAP_REBUILD_THRESHOLD_MS, DEFAULT_BUILD_WAIT_SECS, MAX_BUILD_WAIT_SECS,
};
use crate::cli::run_export_format;
use crate::detect::{plain_path_string, resolve_root_repo};
use crate::export_report::render_graph_report;
use crate::extract_structured::get_section;
use crate::global::{default_global_graph_paths, global_query, load_global_graph};
use crate::hooks::{
    check_behind_head, check_staleness, load_existing_graph, resolve_atlas_dir, BehindHeadInfo,
    ATLAS_BIN_NAME, ATLAS_JSON_NAME,
};
use crate::impact::{
    diff_impact, diff_impact_between, diff_impact_for_files, resolve_commit_range, try_cross_impact,
};
use crate::query::{explain_concept, query_subgraph, shortest_path};
use crate::types::AtlasGraph;
use crate::velum::fence::fence_stored_data;
use crate::velum::http::{AuthLevel, HttpRequest, HttpResponse, HttpServer, ServerConfig};
use crate::velum::json::JsonValue;
use crate::velum::mcp::{
    handle_jsonrpc_line, serve_stdio, Access, ErrorClass, McpHandler, McpServerInfo, ResourceSpec,
    ToolAnnotations, ToolResult, ToolSpec,
};
use crate::velum::privacy::{redact, PrivacyMode};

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

struct CachedGraphEntry {
    root: PathBuf,
    atlas_dir: PathBuf,
    mtime: Option<SystemTime>,
    preloaded: bool,
    graph: Arc<AtlasGraph>,
}

struct LruGraphCache {
    capacity: usize,
    entries: VecDeque<CachedGraphEntry>,
}

impl LruGraphCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: VecDeque::with_capacity(capacity.max(1)),
        }
    }

    fn artifact_mtime(atlas_dir: &Path) -> Option<SystemTime> {
        let bin = atlas_dir.join(ATLAS_BIN_NAME);
        if let Ok(m) = fs::metadata(&bin) {
            return m.modified().ok();
        }
        let json = atlas_dir.join(ATLAS_JSON_NAME);
        fs::metadata(&json).ok().and_then(|m| m.modified().ok())
    }

    fn get_or_load(&mut self, canonical_root: &Path) -> Result<Arc<AtlasGraph>, String> {
        let atlas_dir = resolve_atlas_dir(canonical_root);
        let cur_mtime = Self::artifact_mtime(&atlas_dir);

        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.root == canonical_root && e.atlas_dir == atlas_dir)
        {
            let valid = (self.entries[pos].mtime == cur_mtime && cur_mtime.is_some())
                || (self.entries[pos].preloaded && cur_mtime.is_none());
            if valid {
                let entry = self.entries.remove(pos).unwrap();
                let arc = Arc::clone(&entry.graph);
                self.entries.push_back(entry);
                return Ok(arc);
            }
            self.entries.remove(pos);
        }

        let loaded = load_existing_graph(&atlas_dir)?;
        let arc = Arc::new(loaded);
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(CachedGraphEntry {
            root: canonical_root.to_path_buf(),
            atlas_dir,
            mtime: cur_mtime,
            preloaded: false,
            graph: Arc::clone(&arc),
        });
        Ok(arc)
    }

    fn insert_preloaded(&mut self, canonical_root: PathBuf, graph: AtlasGraph) {
        let atlas_dir = resolve_atlas_dir(&canonical_root);
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.root == canonical_root && e.atlas_dir == atlas_dir)
        {
            self.entries.remove(pos);
        }
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        let mtime = Self::artifact_mtime(&atlas_dir);
        self.entries.push_back(CachedGraphEntry {
            root: canonical_root,
            atlas_dir,
            mtime,
            preloaded: true,
            graph: Arc::new(graph),
        });
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Pure-std MCP handler for Atlas.
pub struct AtlasMcpHandler {
    default_root: PathBuf,
    cache: Mutex<LruGraphCache>,
    builds: BuildCoordinator,
    mem_harness_mode: bool,
    read_only: bool,
}

impl AtlasMcpHandler {
    /// Creates a read-write [`AtlasMcpHandler`] rooted at `default_root`.
    pub fn new(default_root: PathBuf) -> Self {
        Self::new_with_access(default_root, Access::ReadWrite)
    }

    /// Creates an [`AtlasMcpHandler`] rooted at `default_root` with explicit read-only / read-write mode.
    pub fn new_with_access(default_root: PathBuf, access: Access) -> Self {
        let resolved = resolve_root_repo(&default_root);
        Self {
            default_root: resolved,
            cache: Mutex::new(LruGraphCache::new(MAX_CACHED_PROJECTS)),
            builds: BuildCoordinator::new(),
            mem_harness_mode: is_mem_harness_mode(),
            read_only: access == Access::ReadOnly,
        }
    }

    /// Creates a handler with an in-memory preloaded graph (handy for tests and embedded use).
    pub fn with_preloaded_graph(root: PathBuf, graph: AtlasGraph) -> Self {
        let handler = Self::new(root.clone());
        let resolved = resolve_root_repo(&root);
        if let Ok(mut guard) = handler.cache.lock() {
            guard.insert_preloaded(resolved, graph);
        }
        handler
    }

    /// Returns the number of currently cached projects (bounded by `MAX_CACHED_PROJECTS = 8`).
    pub fn cached_project_count(&self) -> usize {
        self.cache.lock().map(|c| c.len()).unwrap_or(0)
    }

    fn resolve_project(&self, args: &JsonValue) -> PathBuf {
        match args.get("project_dir").and_then(JsonValue::as_str) {
            Some(p) if !p.trim().is_empty() => resolve_root_repo(Path::new(p.trim())),
            _ => self.default_root.clone(),
        }
    }

    fn raw_project_path(&self, args: &JsonValue) -> PathBuf {
        match args.get("project_dir").and_then(JsonValue::as_str) {
            Some(p) if !p.trim().is_empty() => PathBuf::from(p.trim()),
            _ => self.default_root.clone(),
        }
    }

    fn load_graph_for_root(&self, canonical_root: &Path) -> Result<Arc<AtlasGraph>, String> {
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| "internal cache lock poisoned".to_string())?;
        cache.get_or_load(canonical_root)
    }

    /// Loads the graph for `root`, refreshing inline if behind HEAD and cheap, or starting
    /// a background build when no graph exists (unless read-only).
    fn load_graph_for_tool(
        &self,
        root: &Path,
        tool_name: &str,
    ) -> Result<(Arc<AtlasGraph>, Option<BehindHeadInfo>), ToolResult> {
        let store = resolve_atlas_dir(root);
        if let Ok(graph) = self.load_graph_for_root(root) {
            let behind = check_behind_head(root, &graph);
            if let Some(info) = behind {
                let on_disk =
                    store.join(ATLAS_BIN_NAME).exists() || store.join(ATLAS_JSON_NAME).exists();
                let cheap = !self.read_only
                    && on_disk
                    && last_build_duration_ms(&store)
                        .map(|ms| ms <= CHEAP_REBUILD_THRESHOLD_MS)
                        .unwrap_or_else(|| graph.node_count() <= 2_500);
                if cheap {
                    if let Ok(Some(_)) = self.builds.try_inline_rebuild(root, &store) {
                        if let Ok(fresh) = self.load_graph_for_root(root) {
                            let still_behind = check_behind_head(root, &fresh);
                            return Ok((fresh, still_behind));
                        }
                    }
                }
                return Ok((graph, Some(info)));
            }
            return Ok((graph, None));
        }

        // No graph exists yet for this project.
        let plain_root = plain_path_string(root);
        let plain_store = plain_path_string(&store);
        if self.read_only {
            return Err(ToolResult::err(
                ErrorClass::NotFound,
                format!(
                    "no graph for {plain_root} (store {plain_store}); this server is read-only: run `atlas build {plain_root}`"
                ),
            ));
        }

        // Check whether a build is already running or the previous build failed.
        if let Some(st) = read_build_state(&store) {
            if st.state == "running" {
                let elapsed = st.elapsed_seconds();
                let remaining = st.estimate.seconds.saturating_sub(elapsed).max(1);
                return Err(ToolResult {
                    text: format!(
                        "still building: about {} more ({} s so far); ask again with {tool_name}.",
                        format_duration_human(remaining),
                        elapsed
                    ),
                    is_error: true,
                    fence_stored_data: false,
                });
            }
            if st.state == "failed" {
                let err_line = st.error.as_deref().unwrap_or("unknown build error");
                return Err(ToolResult::err(
                    ErrorClass::Internal,
                    format!(
                        "the last build of {plain_root} failed: {err_line}. Call atlas_build to try again."
                    ),
                ));
            }
        } else if is_build_lock_active(&store) {
            return Err(ToolResult {
                text: format!(
                    "still building: about 10 s more (0 s so far); ask again with {tool_name}."
                ),
                is_error: true,
                fence_stored_data: false,
            });
        }

        let est = match estimate_build(root, 10_000) {
            Ok(e) => e,
            Err(e) => return Err(ToolResult::err(ErrorClass::InvalidParams, e)),
        };

        match self.builds.start_background(root, &store, est.clone(), false) {
            Ok(StartOutcome::Started) => Err(ToolResult {
                text: format!(
                    "started: about {}; ask again with {tool_name}. Estimated {} files, ~{} MB memory, ~{} MB disk.",
                    format_duration_human(est.seconds),
                    est.files,
                    est.memory_mb,
                    est.disk_mb
                ),
                is_error: true,
                fence_stored_data: false,
            }),
            Ok(StartOutcome::AlreadyRunning {
                elapsed_seconds,
                estimate,
            }) => {
                let remaining = estimate.seconds.saturating_sub(elapsed_seconds).max(1);
                Err(ToolResult {
                    text: format!(
                        "still building: about {} more ({} s so far); ask again with {tool_name}.",
                        format_duration_human(remaining),
                        elapsed_seconds
                    ),
                    is_error: true,
                    fence_stored_data: false,
                })
            }
            Err(e) => Err(ToolResult::err(ErrorClass::Internal, e)),
        }
    }

    fn finish_read_json(mut val: JsonValue, behind: Option<BehindHeadInfo>) -> ToolResult {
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
        ToolResult::ok_fenced(val.to_json_string())
    }

    fn stats_json(&self, root: &Path, graph: &AtlasGraph) -> JsonValue {
        let bin_path = resolve_atlas_dir(root).join(ATLAS_BIN_NAME);
        let staleness = check_staleness(root, &bin_path);
        let god_count = graph.nodes.iter().filter(|n| n.is_god_node).count();
        let mut by_lang: BTreeMap<String, i64> = BTreeMap::new();
        let mut by_kind: BTreeMap<String, i64> = BTreeMap::new();
        for n in &graph.nodes {
            *by_lang.entry(n.language.clone()).or_insert(0) += 1;
            *by_kind.entry(n.kind.as_str().to_string()).or_insert(0) += 1;
        }
        let ledger = JsonValue::Array(graph.tool_ledger.iter().map(|e| e.to_json()).collect());
        JsonValue::object(vec![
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
                    vec![
                        ("project_dir", prop("string", "Optional checkout or worktree directory (default: server's project).")),
                        ("wait_seconds", prop("integer", "Seconds to wait for the build to finish before returning running status (default 20, max 600).")),
                        ("estimate_only", prop("boolean", "If true, return cost estimate without starting a build.")),
                        ("force", prop("boolean", "If true, save even when the new graph is much smaller than the previous one.")),
                    ],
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
                    vec![
                        ("query", prop("string", "Search terms, symbol name, or file name to explore.")),
                        ("project_dir", prop("string", "Optional repository or worktree path.")),
                        ("max_nodes", prop("integer", "Maximum nodes in returned subgraph (default 24).")),
                        ("max_chars", prop("integer", "Maximum compact JSON character budget (default 12000).")),
                        ("fuzzy", prop("boolean", "Allow typo fallback when exact terms do not match (default true).")),
                    ],
                    &["query"],
                ),
                annotations: read_only_ann("Query Architectural Subgraph"),
            },
            ToolSpec {
                name: "atlas_shortest_path".to_string(),
                description: "Call when tracing how two symbols, tables, or components connect through the graph. Returns the strongest short path and each hop's relation.".to_string(),
                input_schema: schema_obj(
                    vec![
                        ("source", prop("string", "Starting symbol name or canonical ID.")),
                        ("target", prop("string", "Destination symbol name or canonical ID.")),
                        ("project_dir", prop("string", "Optional repository or worktree path.")),
                        ("max_depth", prop("integer", "Maximum hop depth (default 6).")),
                    ],
                    &["source", "target"],
                ),
                annotations: read_only_ann("Shortest Architectural Path"),
            },
            ToolSpec {
                name: "atlas_explain_concept".to_string(),
                description: "Call when you need a single symbol's role, community, callers/callees, and links to SQL, infrastructure, or docs. Returns found:false when no symbol matches.".to_string(),
                input_schema: schema_obj(
                    vec![
                        ("query", prop("string", "Symbol name or canonical ID to explain.")),
                        ("project_dir", prop("string", "Optional repository or worktree path.")),
                        ("attached_memories", prop_array_str("Optional note strings to attach to the explanation.")),
                    ],
                    &["query"],
                ),
                annotations: read_only_ann("Explain Architectural Concept"),
            },
            ToolSpec {
                name: "atlas_communities".to_string(),
                description: "Call first to see the repository's high-level subsystem map before reading files. Lists clustered subsystems with distinct labels, member counts, and optional member drill-down.".to_string(),
                input_schema: schema_obj(
                    vec![
                        ("project_dir", prop("string", "Optional repository or worktree path.")),
                        ("community_id", prop("integer", "Optional community ID to list its member symbols.")),
                        ("limit", prop("integer", "Maximum communities to return (default 50).")),
                    ],
                    &[],
                ),
                annotations: read_only_ann("List Subsystems"),
            },
            ToolSpec {
                name: "atlas_god_nodes".to_string(),
                description: "Call to find the highest-coupling hubs and core bottlenecks before refactoring. Lists top code and file hubs ranked by degree, centrality, and cross-subsystem links.".to_string(),
                input_schema: schema_obj(
                    vec![
                        ("project_dir", prop("string", "Optional repository or worktree path.")),
                        ("limit", prop("integer", "Maximum hubs to return (default 20).")),
                    ],
                    &[],
                ),
                annotations: read_only_ann("List High-Coupling Hubs"),
            },
            ToolSpec {
                name: "atlas_surprises".to_string(),
                description: "Call during architecture review to surface unexpected cross-subsystem or cross-modal links (code to SQL, Terraform, COBOL, or ADRs).".to_string(),
                input_schema: schema_obj(
                    vec![
                        ("project_dir", prop("string", "Optional repository or worktree path.")),
                        ("limit", prop("integer", "Maximum surprising links (default 20).")),
                    ],
                    &[],
                ),
                annotations: read_only_ann("Surprising Connections"),
            },
            ToolSpec {
                name: "atlas_questions".to_string(),
                description: "Call when starting an unfamiliar repo audit to get concrete architectural questions about high-coupling hubs, cross-subsystem bridges, and cross-modal contracts.".to_string(),
                input_schema: schema_obj(
                    vec![
                        ("project_dir", prop("string", "Optional repository or worktree path.")),
                        ("limit", prop("integer", "Maximum questions to return (default 15).")),
                    ],
                    &[],
                ),
                annotations: read_only_ann("Suggested Architecture Questions"),
            },
            ToolSpec {
                name: "atlas_hyperedges".to_string(),
                description: "Call to inspect multi-entity group relationships (such as shared transactions or workflows linking three or more nodes).".to_string(),
                input_schema: schema_obj(
                    vec![
                        ("project_dir", prop("string", "Optional repository or worktree path.")),
                        ("limit", prop("integer", "Maximum hyperedges to return (default 50).")),
                    ],
                    &[],
                ),
                annotations: read_only_ann("List Hyperedges"),
            },
            ToolSpec {
                name: "atlas_get_section".to_string(),
                description: "Call when you need the body of one Markdown heading from a repository document without reading the whole file (confined to repo root and secret-redacted).".to_string(),
                input_schema: schema_obj(
                    vec![
                        ("file", prop("string", "Relative path to Markdown file inside repository.")),
                        ("heading", prop("string", "Heading text to extract.")),
                        ("project_dir", prop("string", "Optional repository or worktree path.")),
                    ],
                    &["file", "heading"],
                ),
                annotations: read_only_ann("Get Redacted Doc Section"),
            },
            ToolSpec {
                name: "atlas_cross_impact".to_string(),
                description: "Call before changing a shared table, interface, or cross-language contract to see downstream blast radius across code, SQL, Terraform, COBOL, and docs.".to_string(),
                input_schema: schema_obj(
                    vec![
                        ("targets", prop_array_str("Target node canonical IDs or labels.")),
                        ("target", prop("string", "Single target node convenience alias.")),
                        ("max_hops", prop("integer", "Maximum traversal hops (default 3).")),
                        ("project_dir", prop("string", "Optional repository or worktree path.")),
                    ],
                    &[],
                ),
                annotations: read_only_ann("Cross-Modal & Cross-Repo Impact"),
            },
            ToolSpec {
                name: "atlas_diff_impact".to_string(),
                description: "Call before committing or reviewing a branch to see which subsystems, hubs, and cross-modal dependencies a local git diff or file list touches.".to_string(),
                input_schema: schema_obj(
                    vec![
                        ("base_ref", prop("string", "Git base ref (default HEAD~1).")),
                        ("head_ref", prop("string", "Git head ref (default HEAD).")),
                        ("files", prop_array_str("Optional explicit changed relative file paths.")),
                        ("project_dir", prop("string", "Optional repository or worktree path.")),
                    ],
                    &[],
                ),
                annotations: read_only_ann("Local Git Diff Impact & Hub Audit"),
            },
            ToolSpec {
                name: "atlas_global_query".to_string(),
                description: "Call in multi-repo workspaces to search symbols and cross-repo links across all repositories in a built global graph.".to_string(),
                input_schema: schema_obj(
                    vec![
                        ("query", prop("string", "Cross-repo concept or symbol query.")),
                        ("repo", prop("string", "Optional repository name filter.")),
                        ("limit", prop("integer", "Maximum results (default 25).")),
                        ("global_graph_path", prop("string", "Optional explicit global-graph.bin path.")),
                    ],
                    &["query"],
                ),
                annotations: read_only_ann("Cross-Repo Global Graph Query"),
            },
            ToolSpec {
                name: "atlas_export".to_string(),
                description: "Call when you need to write graph artifacts to disk (report, html, gfy1, callflow, tree, wiki, obsidian, canvas, graphml, svg, cypher, or all).".to_string(),
                input_schema: schema_obj(
                    vec![
                        ("format", prop("string", "Export format: report|html|gfy1|callflow|tree|wiki|obsidian|canvas|graphml|svg|cypher|all.")),
                        ("out_dir", prop("string", "Optional relative output directory inside the repository (default .atlas/exports, or $ATLAS_DIR/exports when ATLAS_DIR is set).")),
                        ("project_dir", prop("string", "Optional repository path.")),
                    ],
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
                    vec![("project_dir", prop("string", "Optional repository or worktree path."))],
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

        let root = self.resolve_project(args);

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
                let wait_seconds = args
                    .get("wait_seconds")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(DEFAULT_BUILD_WAIT_SECS)
                    .min(MAX_BUILD_WAIT_SECS);
                let estimate_only = args
                    .get("estimate_only")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let force = args
                    .get("force")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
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
                ToolResult {
                    text: ans.to_json_string(),
                    is_error: is_err,
                    fence_stored_data: false,
                }
            }
            "atlas_query_subgraph" => {
                let Some(q) = args.get("query").and_then(JsonValue::as_str) else {
                    return ToolResult::err(ErrorClass::InvalidParams, "missing 'query'");
                };
                let max_nodes = args
                    .get("max_nodes")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(24) as usize;
                let max_chars = args
                    .get("max_chars")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(12_000) as usize;
                let fuzzy = args
                    .get("fuzzy")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(true);
                match self.load_graph_for_tool(&root, name) {
                    Ok((g, behind)) => {
                        let behind_overhead = behind.as_ref().map_or(0, |info| {
                            let commits_len =
                                info.behind_commits.map_or(4, |n| n.to_string().len());
                            // `,"behind_commits":<n>,"analysed_at":"<ts>","analysed_commit":"<sha>"`
                            64 + commits_len + info.analysed_at.len() + info.analysed_commit.len()
                        });
                        let effective_budget = max_chars.saturating_sub(behind_overhead);
                        let res = query_subgraph(&g, q, max_nodes, effective_budget, fuzzy);
                        Self::finish_read_json(res.to_json(&g), behind)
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
                let max_depth = args
                    .get("max_depth")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(6) as usize;
                match self.load_graph_for_tool(&root, name) {
                    Ok((g, behind)) => match shortest_path(&g, src, tgt, max_depth) {
                        Some(p) => Self::finish_read_json(p.to_json(&g), behind),
                        None => Self::finish_read_json(
                            JsonValue::object(vec![
                                ("found", JsonValue::Bool(false)),
                                ("source", JsonValue::Str(src.to_string())),
                                ("target", JsonValue::Str(tgt.to_string())),
                            ]),
                            behind,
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
                match self.load_graph_for_tool(&root, name) {
                    Ok((g, behind)) => {
                        let out = explain_concept(&g, q, &memories);
                        Self::finish_read_json(out, behind)
                    }
                    Err(res) => res,
                }
            }
            "atlas_communities" => {
                let limit = args.get("limit").and_then(JsonValue::as_u64).unwrap_or(50) as usize;
                let filter_id = args.get("community_id").and_then(JsonValue::as_u64);
                match self.load_graph_for_tool(&root, name) {
                    Ok((g, behind)) => {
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
                        Self::finish_read_json(val, behind)
                    }
                    Err(res) => res,
                }
            }
            "atlas_god_nodes" => {
                let limit = args.get("limit").and_then(JsonValue::as_u64).unwrap_or(20) as usize;
                match self.load_graph_for_tool(&root, name) {
                    Ok((g, behind)) => {
                        Self::finish_read_json(Self::god_nodes_json(&g, limit), behind)
                    }
                    Err(res) => res,
                }
            }
            "atlas_surprises" => {
                let limit = args.get("limit").and_then(JsonValue::as_u64).unwrap_or(20) as usize;
                match self.load_graph_for_tool(&root, name) {
                    Ok((g, behind)) => {
                        Self::finish_read_json(Self::surprises_json(&g, limit), behind)
                    }
                    Err(res) => res,
                }
            }
            "atlas_questions" => {
                let limit = args.get("limit").and_then(JsonValue::as_u64).unwrap_or(15) as usize;
                match self.load_graph_for_tool(&root, name) {
                    Ok((g, behind)) => {
                        Self::finish_read_json(Self::questions_json(&g, limit), behind)
                    }
                    Err(res) => res,
                }
            }
            "atlas_hyperedges" => {
                let limit = args.get("limit").and_then(JsonValue::as_u64).unwrap_or(50) as usize;
                match self.load_graph_for_tool(&root, name) {
                    Ok((g, behind)) => {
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
                        Self::finish_read_json(val, behind)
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
                        ToolResult::ok_fenced(redacted)
                    }
                    Err(e) => {
                        let class = if e.to_ascii_lowercase().contains("escape")
                            || e.to_ascii_lowercase().contains("symlink")
                            || e.to_ascii_lowercase().contains("traversal")
                            || e.to_ascii_lowercase().contains("absolute")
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
                let max_hops = args
                    .get("max_hops")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(3) as usize;
                match self.load_graph_for_tool(&root, name) {
                    Ok((g, behind)) => match try_cross_impact(&g, &targets, max_hops) {
                        Ok(val) => Self::finish_read_json(val, behind),
                        Err(e) => ToolResult::err(ErrorClass::NotFound, e),
                    },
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

                if explicit_files.is_none() {
                    // Check revisions BEFORE touching or building the graph so an injected git
                    // option is always refused immediately with InvalidParams.
                    if let Err(e) = resolve_commit_range(&root, base_ref, head_ref) {
                        return ToolResult::err(ErrorClass::InvalidParams, e);
                    }
                }

                match self.load_graph_for_tool(&root, name) {
                    Ok((g, behind)) => {
                        if let Some(files) = explicit_files {
                            let rep = diff_impact_for_files(&g, base_ref, head_ref, &files, None);
                            Self::finish_read_json(rep.to_json(), behind)
                        } else {
                            let range = match resolve_commit_range(&root, base_ref, head_ref) {
                                Ok(range) => range,
                                Err(e) => return ToolResult::err(ErrorClass::InvalidParams, e),
                            };
                            match diff_impact_between(&g, &root, &range, None) {
                                Ok(rep) => Self::finish_read_json(rep.to_json(), behind),
                                Err(e) => ToolResult::err(ErrorClass::Internal, e),
                            }
                        }
                    }
                    Err(res) => res,
                }
            }
            "atlas_global_query" => {
                let Some(q) = args.get("query").and_then(JsonValue::as_str) else {
                    return ToolResult::err(ErrorClass::InvalidParams, "missing 'query'");
                };
                let repo_filter = args.get("repo").and_then(JsonValue::as_str);
                let limit = args.get("limit").and_then(JsonValue::as_u64).unwrap_or(25) as usize;
                let global_path = match args.get("global_graph_path").and_then(JsonValue::as_str) {
                    Some(p) if !p.trim().is_empty() => PathBuf::from(p.trim()),
                    _ => default_global_graph_paths().0,
                };
                match load_global_graph(&global_path) {
                    Ok(gg) => {
                        let out = global_query(&gg, q, repo_filter, limit);
                        ToolResult::ok_fenced(out.to_json_string())
                    }
                    Err(e) => ToolResult::err(ErrorClass::NotFound, e),
                }
            }
            "atlas_export" => {
                let Some(format) = args.get("format").and_then(JsonValue::as_str) else {
                    return ToolResult::err(ErrorClass::InvalidParams, "missing 'format'");
                };
                let out_dir = match args.get("out_dir").and_then(JsonValue::as_str) {
                    Some(rel) if !rel.trim().is_empty() => {
                        let trimmed = rel.trim();
                        if trimmed.contains('\0')
                            || trimmed.starts_with('/')
                            || trimmed.starts_with('\\')
                            || trimmed.contains(':')
                        {
                            return ToolResult::err(
                                ErrorClass::PolicyDenied,
                                "out_dir must be a relative path confined inside project_dir",
                            );
                        }
                        let p = Path::new(trimmed);
                        if p.is_absolute()
                            || p.components().any(|c| {
                                !matches!(
                                    c,
                                    std::path::Component::Normal(_) | std::path::Component::CurDir
                                )
                            })
                        {
                            return ToolResult::err(
                                ErrorClass::PolicyDenied,
                                "out_dir must be a relative path confined inside project_dir",
                            );
                        }
                        let canon_root =
                            std::fs::canonicalize(&root).unwrap_or_else(|_| root.clone());
                        let mut cur = canon_root.clone();
                        for comp in p.components() {
                            if let std::path::Component::Normal(seg) = comp {
                                cur.push(seg);
                                if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                                    if crate::detect::is_symlink_or_reparse(&meta) {
                                        return ToolResult::err(
                                            ErrorClass::PolicyDenied,
                                            "out_dir cannot traverse symlinks or junctions",
                                        );
                                    }
                                    if let Ok(canon_cur) = std::fs::canonicalize(&cur) {
                                        if !canon_cur.starts_with(&canon_root) {
                                            return ToolResult::err(
                                                ErrorClass::PolicyDenied,
                                                "out_dir escapes project_dir",
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        cur
                    }
                    _ => resolve_atlas_dir(&root).join("exports"),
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
                            ToolResult::ok(payload.to_json_pretty())
                        }
                        Err(e) => ToolResult::err(ErrorClass::InvalidParams, e),
                    },
                    Err(e) => ToolResult::err(ErrorClass::NotFound, e),
                }
            }
            "atlas_graph_stats" => match self.load_graph_for_tool(&root, name) {
                Ok((g, behind)) => Self::finish_read_json(self.stats_json(&root, &g), behind),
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
        let g = self
            .load_graph_for_root(&self.default_root)
            .map_err(|e| (ErrorClass::NotFound, e))?;

        let raw = match uri {
            "atlas://report" => {
                let surprises = find_surprising_connections(&g, 20);
                let questions = generate_questions(&g, 15);
                let bin = resolve_atlas_dir(&self.default_root).join(ATLAS_BIN_NAME);
                let stale = check_staleness(&self.default_root, &bin);
                render_graph_report(&g, &surprises, &questions, None, Some(&stale.reason))
            }
            "atlas://stats" => self.stats_json(&self.default_root, &g).to_json_pretty(),
            "atlas://god-nodes" => Self::god_nodes_json(&g, 25).to_json_pretty(),
            "atlas://surprises" => Self::surprises_json(&g, 25).to_json_pretty(),
            "atlas://audit" => {
                let diff_json = match diff_impact(&g, &self.default_root, "HEAD~1", "HEAD", None) {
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
                audit.to_json_pretty()
            }
            "atlas://questions" => Self::questions_json(&g, 20).to_json_pretty(),
            _ => return Err((ErrorClass::NotFound, format!("unknown resource uri: {uri}"))),
        };

        Ok(fence_stored_data(&raw))
    }
}

/// Runs the `atlas-mcp` server over stdio (default) or HTTP (`--http <addr>`).
pub fn run_mcp_server(
    repo_root: PathBuf,
    access: Access,
    http_addr: Option<String>,
) -> Result<(), String> {
    let handler = Arc::new(AtlasMcpHandler::new_with_access(repo_root, access));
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
    let mut access = Access::ReadWrite;
    let mut http_addr: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repo" | "--root" if i + 1 < args.len() => {
                repo_root = PathBuf::from(&args[i + 1]);
                i += 2;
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
                    "atlas-mcp {}\n\nUsage: atlas-mcp [--repo <path>] [--readonly] [--http <addr>]",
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

    match run_mcp_server(repo_root, access, http_addr) {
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

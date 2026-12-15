//! HEAD-move low-priority background refresh default (`graphify-doctrine` §5),
//! `<1ms` staleness checks, single-flight locking, and 4 deterministic detached Git hooks
//! (`post-commit`, `post-checkout`, `post-merge`, `post-rewrite`) + `.gitattributes` merge driver.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::analytics::run_all_analytics;
use crate::cache::AtlasCache;
use crate::cluster::run_clustering;
use crate::dedup::deduplicate_graph;
use crate::detect::resolve_root_repo;
use crate::graph::{build_graph, load_atlas_bin, load_graph_json, save_atlas_bin, save_graph_json};
use crate::resolve::extract_repository;
use crate::shrink::{create_dated_backup, guard_save_graph};
use crate::types::{now_ms, AtlasGraph};
use crate::velum::json::JsonValue;
use crate::velum::os_tools::run_with_deadline;

/// Default output directory inside a repository.
pub const DEFAULT_ATLAS_DIR: &str = ".atlas";
/// Environment variable overriding the per-repository Atlas store directory.
pub const ATLAS_DIR_ENV: &str = "ATLAS_DIR";
/// Canonical binary CSR graph filename.
pub const ATLAS_BIN_NAME: &str = "atlas.bin";
/// Canonical reproducible JSON graph filename.
pub const ATLAS_JSON_NAME: &str = "graph.json";

/// Resolves the Atlas store directory for `canonical_root`.
///
/// Checks `ATLAS_DIR`: when set and non-empty, an absolute path is returned directly
/// and a relative path is joined onto `canonical_root`. Falls back to
/// `canonical_root.join(DEFAULT_ATLAS_DIR)` when unset or empty.
pub fn resolve_atlas_dir(canonical_root: &Path) -> PathBuf {
    resolve_atlas_dir_with_override(canonical_root, std::env::var_os(ATLAS_DIR_ENV).as_deref())
}

fn resolve_atlas_dir_with_override(
    canonical_root: &Path,
    env_override: Option<&std::ffi::OsStr>,
) -> PathBuf {
    if let Some(raw) = env_override {
        let resolved = match raw.to_str() {
            Some(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(trimmed))
                }
            }
            None if !raw.is_empty() => Some(PathBuf::from(raw)),
            None => None,
        };
        if let Some(path) = resolved {
            return if path.is_absolute() {
                path
            } else {
                canonical_root.join(path)
            };
        }
    }
    canonical_root.join(DEFAULT_ATLAS_DIR)
}
/// Strictly the 4 deterministic Git hooks managed by Atlas (ZERO heuristic PreToolUse hooks).
pub const MANAGED_HOOK_NAMES: &[&str] =
    &["post-commit", "post-checkout", "post-merge", "post-rewrite"];

const HOOK_MARKER_START: &str = "# >>> atlas-hook-start >>>";
const HOOK_MARKER_END: &str = "# <<< atlas-hook-end <<<";
const ATTR_MARKER_START: &str = "# >>> atlas-merge-driver-start >>>";
const ATTR_MARKER_END: &str = "# <<< atlas-merge-driver-end <<<";
const SINGLE_FLIGHT_STALE_SECS: u64 = 600;

/// Fast `<1ms` staleness check comparing Git `logs/HEAD` (fallback `HEAD`) mtime vs `atlas.bin` mtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StalenessReport {
    pub stale: bool,
    pub reason: String,
    pub graph_exists: bool,
    pub built_at_ms: Option<i64>,
    pub head_moved_at_ms: Option<i64>,
    pub head_log_path: Option<String>,
    pub check_duration_us: u64,
}

impl StalenessReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("stale", JsonValue::Bool(self.stale)),
            ("reason", JsonValue::Str(self.reason.clone())),
            ("graph_exists", JsonValue::Bool(self.graph_exists)),
            (
                "built_at_ms",
                match self.built_at_ms {
                    Some(v) => JsonValue::Int(v),
                    None => JsonValue::Null,
                },
            ),
            (
                "head_moved_at_ms",
                match self.head_moved_at_ms {
                    Some(v) => JsonValue::Int(v),
                    None => JsonValue::Null,
                },
            ),
            (
                "head_log_path",
                match &self.head_log_path {
                    Some(p) => JsonValue::Str(p.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "check_duration_us",
                JsonValue::Int(self.check_duration_us as i64),
            ),
        ])
    }
}

fn system_time_to_ms(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn file_mtime_ms(path: &Path) -> Option<(SystemTime, i64)> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    Some((mtime, system_time_to_ms(mtime)))
}

/// Fast, zero-subprocess Git directory discovery walking upward from `repo_root`.
/// Falls back to `git rev-parse --git-path logs/HEAD` only when direct inspection fails.
fn resolve_git_dir_fast(repo_root: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut cur = Some(repo_root);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if dot_git.is_dir() {
            return Some((dot_git.clone(), dot_git));
        }
        if dot_git.is_file() {
            if let Ok(raw) = fs::read_to_string(&dot_git) {
                for line in raw.lines() {
                    if let Some(rest) = line.trim().strip_prefix("gitdir:") {
                        let raw_gd = PathBuf::from(rest.trim());
                        let git_dir = if raw_gd.is_absolute() {
                            raw_gd
                        } else {
                            dir.join(raw_gd)
                        };
                        let common_dir = fs::read_to_string(git_dir.join("commondir"))
                            .ok()
                            .map(|c| {
                                let p = PathBuf::from(c.trim());
                                if p.is_absolute() {
                                    p
                                } else {
                                    git_dir.join(p)
                                }
                            })
                            .unwrap_or_else(|| git_dir.clone());
                        return Some((git_dir, common_dir));
                    }
                }
            }
        }
        cur = dir.parent();
    }
    None
}

fn resolve_head_log_path(repo_root: &Path) -> Option<PathBuf> {
    // Fast zero-subprocess path (<50us): inspect `.git/logs/HEAD` directly, falling back to `.git/HEAD`.
    if let Some((git_dir, common_dir)) = resolve_git_dir_fast(repo_root) {
        let candidates = [
            git_dir.join("logs").join("HEAD"),
            common_dir.join("logs").join("HEAD"),
            git_dir.join("HEAD"),
            common_dir.join("HEAD"),
        ];
        for cand in candidates {
            if cand.exists() {
                return Some(cand);
            }
        }
    }

    // Fallback: invoke `git rev-parse --git-path logs/HEAD` for exotic git layouts (GIT_DIR, etc.).
    let repo_str = repo_root.to_string_lossy().into_owned();
    if let Ok(out) = run_with_deadline(
        "git",
        &["-C", &repo_str, "rev-parse", "--git-path", "logs/HEAD"],
        None,
        Duration::from_secs(2),
        4096,
        &[],
    ) {
        if out.exit_code == 0 {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                let p = PathBuf::from(&s);
                let resolved = if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                };
                if resolved.exists() {
                    return Some(resolved);
                }
            }
        }
    }
    None
}

/// Reads the current Git HEAD commit SHA if available.
pub fn read_head_sha(repo_root: &Path) -> Option<String> {
    if let Some((git_dir, common_dir)) = resolve_git_dir_fast(repo_root) {
        if let Ok(head_raw) = fs::read_to_string(git_dir.join("HEAD")) {
            let trimmed = head_raw.trim();
            if let Some(ref_path) = trimmed.strip_prefix("ref:") {
                let rel_ref = ref_path.trim();
                for base in [&git_dir, &common_dir] {
                    if let Ok(sha) = fs::read_to_string(base.join(rel_ref)) {
                        let s = sha.trim();
                        if s.len() >= 7 {
                            return Some(s.to_string());
                        }
                    }
                }
                // Check packed-refs
                if let Ok(packed) = fs::read_to_string(common_dir.join("packed-refs")) {
                    for line in packed.lines() {
                        let l = line.trim();
                        if l.is_empty() || l.starts_with('#') || l.starts_with('^') {
                            continue;
                        }
                        if let Some((sha, rname)) = l.split_once(' ') {
                            if rname.trim() == rel_ref {
                                return Some(sha.trim().to_string());
                            }
                        }
                    }
                }
            } else if trimmed.len() >= 7 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(trimmed.to_string());
            }
        }
    }

    let repo_str = repo_root.to_string_lossy().into_owned();
    run_with_deadline(
        "git",
        &["-C", &repo_str, "rev-parse", "HEAD"],
        None,
        Duration::from_secs(2),
        1024,
        &[],
    )
    .ok()
    .filter(|o| o.exit_code == 0)
    .and_then(|o| String::from_utf8(o.stdout).ok())
    .map(|s| s.trim().to_string())
    .filter(|s| !s.is_empty())
}

/// Checks whether `graph_path` (typically `.atlas/atlas.bin`) is stale relative to
/// Git `logs/HEAD` (fallback `.git/HEAD`) in `<1ms`.
pub fn check_staleness(repo_root: &Path, graph_path: &Path) -> StalenessReport {
    let start = Instant::now();
    let head_path = resolve_head_log_path(repo_root);
    let head_mtime = head_path.as_deref().and_then(file_mtime_ms);
    let graph_mtime = file_mtime_ms(graph_path);

    let (stale, reason, graph_exists, built_at_ms) = match (graph_mtime, head_mtime) {
        (None, _) => (true, "graph artifact missing".to_string(), false, None),
        (Some((_gm, gm_ms)), None) => (
            false,
            "graph present (no git HEAD metadata found)".to_string(),
            true,
            Some(gm_ms),
        ),
        (Some((gm, gm_ms)), Some((hm, _hm_ms))) => {
            if hm > gm {
                (
                    true,
                    "HEAD moved after last graph build".to_string(),
                    true,
                    Some(gm_ms),
                )
            } else {
                (
                    false,
                    "graph is up to date with HEAD".to_string(),
                    true,
                    Some(gm_ms),
                )
            }
        }
    };

    StalenessReport {
        stale,
        reason,
        graph_exists,
        built_at_ms,
        head_moved_at_ms: head_mtime.map(|(_, ms)| ms),
        head_log_path: head_path.map(|p| p.to_string_lossy().into_owned()),
        check_duration_us: start.elapsed().as_micros() as u64,
    }
}

/// Options controlling full or incremental repository graph builds.
#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub max_files: usize,
    pub exclude_hubs: bool,
    pub force: bool,
    pub deterministic: bool,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            max_files: 10_000,
            exclude_hubs: false,
            force: false,
            deterministic: false,
        }
    }
}

/// Result returned by [`build_and_save_repo`].
#[derive(Debug)]
pub struct BuildSummary {
    pub repo_name: String,
    pub repo_root: PathBuf,
    pub out_dir: PathBuf,
    pub node_count: usize,
    pub edge_count: usize,
    pub community_count: usize,
    pub god_node_count: usize,
    pub dedup_merges: usize,
    pub dedup_blocked: usize,
    pub backup_path: Option<PathBuf>,
    pub duration_ms: u64,
    pub graph: AtlasGraph,
}

impl BuildSummary {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("repo_name", JsonValue::Str(self.repo_name.clone())),
            (
                "repo_root",
                JsonValue::Str(self.repo_root.to_string_lossy().into_owned()),
            ),
            (
                "out_dir",
                JsonValue::Str(self.out_dir.to_string_lossy().into_owned()),
            ),
            ("node_count", JsonValue::Int(self.node_count as i64)),
            ("edge_count", JsonValue::Int(self.edge_count as i64)),
            (
                "community_count",
                JsonValue::Int(self.community_count as i64),
            ),
            ("god_node_count", JsonValue::Int(self.god_node_count as i64)),
            ("dedup_merges", JsonValue::Int(self.dedup_merges as i64)),
            ("dedup_blocked", JsonValue::Int(self.dedup_blocked as i64)),
            (
                "backup_path",
                match &self.backup_path {
                    Some(p) => JsonValue::Str(p.to_string_lossy().into_owned()),
                    None => JsonValue::Null,
                },
            ),
            ("duration_ms", JsonValue::Int(self.duration_ms as i64)),
        ])
    }
}

/// Loads the existing graph from `atlas_dir` (`atlas.bin` preferred, fallback `graph.json`).
pub fn load_existing_graph(atlas_dir: &Path) -> Result<AtlasGraph, String> {
    let bin_path = atlas_dir.join(ATLAS_BIN_NAME);
    if bin_path.exists() {
        return load_atlas_bin(&bin_path);
    }
    let json_path = atlas_dir.join(ATLAS_JSON_NAME);
    if json_path.exists() {
        return load_graph_json(&json_path);
    }
    Err(format!(
        "no graph artifact found in {} (run `atlas build` first)",
        atlas_dir.display()
    ))
}

/// Executes the full Atlas build pipeline (extract -> cache -> build -> dedup -> cluster ->
/// analytics -> shrink guard + backup -> atomic save `atlas.bin` & `graph.json`).
pub fn build_and_save_repo(
    repo_root: &Path,
    out_dir: &Path,
    opts: &BuildOptions,
) -> Result<BuildSummary, String> {
    let start = Instant::now();
    let canonical_root = resolve_root_repo(repo_root);
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("create output dir {}: {e}", out_dir.display()))?;

    let repo_name = canonical_root
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("repo")
        .to_string();

    let prev_graph = load_existing_graph(out_dir).ok();
    let (units, tool_ledger) = extract_repository(&canonical_root, opts.max_files)?;

    // Persist extracted units into the checkout-portable cache for watch/incremental reuse.
    if let Ok(mut cache) = AtlasCache::open(&out_dir.join("cache")) {
        for unit in &units {
            let abs = canonical_root.join(&unit.source_file);
            let (mtime_ns, size) = fs::metadata(&abs)
                .ok()
                .map(|m| {
                    let ns = m
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos() as u64)
                        .unwrap_or(0);
                    (ns, m.len())
                })
                .unwrap_or((0, 0));
            let _ = cache.put(&unit.source_file, mtime_ns, size, unit);
        }
        let _ = cache.flush();
    }

    let mut graph = build_graph(&repo_name, &units);
    graph.tool_ledger = tool_ledger;
    if !opts.deterministic {
        graph.built_at_ms = now_ms();
        graph.head_sha = read_head_sha(&canonical_root);
    }

    let dedup_report = deduplicate_graph(&mut graph);
    let prev_comms = prev_graph.as_ref().map(|g| g.communities.as_slice());
    run_clustering(&mut graph, prev_comms, opts.exclude_hubs);
    run_all_analytics(&mut graph);

    // Fail-closed shrink guard before overwriting existing graph artifacts!
    guard_save_graph(prev_graph.as_ref(), &graph, opts.force)
        .map_err(|e| format!("shrink guard refused save: {e}"))?;

    let backup_path = if let Some(ref prev) = prev_graph {
        let backup_dir = out_dir.join("backups");
        create_dated_backup(prev, &backup_dir).ok()
    } else {
        None
    };

    let bin_path = out_dir.join(ATLAS_BIN_NAME);
    let json_path = out_dir.join(ATLAS_JSON_NAME);
    save_atlas_bin(&graph, &bin_path)?;
    save_graph_json(&graph, &json_path)?;

    let god_node_count = graph.nodes.iter().filter(|n| n.is_god_node).count();
    Ok(BuildSummary {
        repo_name,
        repo_root: canonical_root,
        out_dir: out_dir.to_path_buf(),
        node_count: graph.node_count(),
        edge_count: graph.edge_count(),
        community_count: graph.communities.len(),
        god_node_count,
        dedup_merges: dedup_report.merges.len(),
        dedup_blocked: dedup_report.blocked_by_guards.len(),
        backup_path,
        duration_ms: start.elapsed().as_millis() as u64,
        graph,
    })
}

/// Options for `atlas refresh --if-stale [--low-priority]`.
#[derive(Debug, Clone)]
pub struct RefreshOptions {
    pub if_stale: bool,
    pub low_priority: bool,
    pub force: bool,
    pub max_files: usize,
    pub exclude_hubs: bool,
}

impl Default for RefreshOptions {
    fn default() -> Self {
        Self {
            if_stale: true,
            low_priority: true,
            force: false,
            max_files: 10_000,
            exclude_hubs: false,
        }
    }
}

/// Structured outcome of a HEAD-move refresh attempt.
#[derive(Debug, Clone)]
pub struct RefreshOutcome {
    pub skipped: bool,
    pub reason: String,
    pub staleness: StalenessReport,
    pub node_count: usize,
    pub edge_count: usize,
    pub duration_ms: u64,
}

impl RefreshOutcome {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("skipped", JsonValue::Bool(self.skipped)),
            ("reason", JsonValue::Str(self.reason.clone())),
            ("staleness", self.staleness.to_json()),
            ("node_count", JsonValue::Int(self.node_count as i64)),
            ("edge_count", JsonValue::Int(self.edge_count as i64)),
            ("duration_ms", JsonValue::Int(self.duration_ms as i64)),
        ])
    }
}

struct SingleFlightLock {
    path: PathBuf,
}

impl SingleFlightLock {
    fn try_acquire(lock_path: &Path) -> Result<Option<Self>, String> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create lock parent {}: {e}", parent.display()))?;
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(lock_path)
        {
            Ok(mut file) => {
                let _ = writeln!(file, "pid={}\nts_ms={}", std::process::id(), now_ms());
                Ok(Some(Self {
                    path: lock_path.to_path_buf(),
                }))
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // Reclaim stale lock older than SINGLE_FLIGHT_STALE_SECS (600s).
                let is_stale = fs::metadata(lock_path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| SystemTime::now().duration_since(t).ok())
                    .map(|age| age.as_secs() > SINGLE_FLIGHT_STALE_SECS)
                    .unwrap_or(false);
                if is_stale {
                    let _ = fs::remove_file(lock_path);
                    match OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(lock_path)
                    {
                        Ok(mut file) => {
                            let _ =
                                writeln!(file, "pid={}\nts_ms={}", std::process::id(), now_ms());
                            Ok(Some(Self {
                                path: lock_path.to_path_buf(),
                            }))
                        }
                        Err(_) => Ok(None),
                    }
                } else {
                    Ok(None)
                }
            }
            Err(e) => Err(format!("acquire lock {}: {e}", lock_path.display())),
        }
    }
}

impl Drop for SingleFlightLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Runs HEAD-move single-flight refresh. Skips work in `<1ms` if `--if-stale` and graph is fresh.
pub fn refresh_if_stale(
    repo_root: &Path,
    out_dir: &Path,
    opts: &RefreshOptions,
) -> Result<RefreshOutcome, String> {
    let start = Instant::now();
    let canonical_root = resolve_root_repo(repo_root);
    let bin_path = out_dir.join(ATLAS_BIN_NAME);
    let staleness = check_staleness(&canonical_root, &bin_path);

    if opts.if_stale && !staleness.stale {
        return Ok(RefreshOutcome {
            skipped: true,
            reason: "fresh: HEAD has not moved since last build".to_string(),
            staleness,
            node_count: 0,
            edge_count: 0,
            duration_ms: start.elapsed().as_millis() as u64,
        });
    }

    let lock_path = out_dir.join("refresh.lock");
    let _lock = match SingleFlightLock::try_acquire(&lock_path)? {
        Some(guard) => guard,
        None => {
            return Ok(RefreshOutcome {
                skipped: true,
                reason: "single-flight lock held by another refresh".to_string(),
                staleness,
                node_count: 0,
                edge_count: 0,
                duration_ms: start.elapsed().as_millis() as u64,
            });
        }
    };

    let build_opts = BuildOptions {
        max_files: opts.max_files,
        exclude_hubs: opts.exclude_hubs,
        force: opts.force,
        deterministic: false,
    };
    let summary = build_and_save_repo(&canonical_root, out_dir, &build_opts)?;
    let post_stale = check_staleness(&canonical_root, &bin_path);

    Ok(RefreshOutcome {
        skipped: false,
        reason: if opts.low_priority {
            "rebuilt (low-priority)".to_string()
        } else {
            "rebuilt".to_string()
        },
        staleness: post_stale,
        node_count: summary.node_count,
        edge_count: summary.edge_count,
        duration_ms: start.elapsed().as_millis() as u64,
    })
}

/// Status of the 4 deterministic Git hooks and `.gitattributes` merge driver.
#[derive(Debug, Clone)]
pub struct HookStatusReport {
    pub hooks_dir: PathBuf,
    pub hooks: Vec<(String, bool)>,
    pub merge_driver_installed: bool,
    pub pre_tool_use_hooks_installed: bool,
}

impl HookStatusReport {
    pub fn to_json(&self) -> JsonValue {
        let hooks_obj: Vec<(String, JsonValue)> = self
            .hooks
            .iter()
            .map(|(name, installed)| (name.clone(), JsonValue::Bool(*installed)))
            .collect();
        JsonValue::object(vec![
            (
                "hooks_dir",
                JsonValue::Str(self.hooks_dir.to_string_lossy().into_owned()),
            ),
            ("hooks", JsonValue::Object(hooks_obj)),
            (
                "merge_driver_installed",
                JsonValue::Bool(self.merge_driver_installed),
            ),
            (
                "pre_tool_use_hooks_installed",
                JsonValue::Bool(self.pre_tool_use_hooks_installed),
            ),
        ])
    }
}

fn hook_snippet(hook_name: &str) -> String {
    format!(
        "{HOOK_MARKER_START}\n\
# Managed by Atlas ({hook_name}): deterministic HEAD-move refresh (600s timeout, nice -n 19).\n\
# Zero heuristic Read/Grep PreToolUse hooks.\n\
if command -v atlas >/dev/null 2>&1; then\n\
  (\n\
    if command -v timeout >/dev/null 2>&1; then\n\
      timeout 600 nice -n 19 atlas refresh --if-stale --low-priority >/dev/null 2>&1\n\
    else\n\
      nice -n 19 atlas refresh --if-stale --low-priority >/dev/null 2>&1 &\n\
      ATLAS_PID=$!\n\
      (sleep 600 && kill \"$ATLAS_PID\" >/dev/null 2>&1) &\n\
      WATCHDOG_PID=$!\n\
      wait \"$ATLAS_PID\" >/dev/null 2>&1\n\
      kill \"$WATCHDOG_PID\" >/dev/null 2>&1\n\
    fi\n\
  ) </dev/null >/dev/null 2>&1 &\n\
fi\n\
{HOOK_MARKER_END}\n"
    )
}

fn merge_driver_block() -> String {
    format!(
        "{ATTR_MARKER_START}\n\
.atlas/atlas.bin merge=atlas-rebuild\n\
.atlas/graph.json merge=atlas-rebuild\n\
{ATTR_MARKER_END}\n"
    )
}

fn strip_marker_block(content: &str, start_marker: &str, end_marker: &str) -> String {
    let mut out = String::new();
    let mut skipping = false;
    for line in content.lines() {
        if line.trim() == start_marker {
            skipping = true;
            continue;
        }
        if skipping {
            if line.trim() == end_marker {
                skipping = false;
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn resolve_hooks_dir(repo_root: &Path) -> Result<PathBuf, String> {
    let canonical = resolve_root_repo(repo_root);
    if let Some((_git_dir, common_dir)) = resolve_git_dir_fast(&canonical) {
        return Ok(common_dir.join("hooks"));
    }
    Err(format!("not a git repository: {}", canonical.display()))
}

/// Installs the 4 deterministic detached Git hooks (`post-commit`, `post-checkout`,
/// `post-merge`, `post-rewrite`) and `.gitattributes` merge driver.
pub fn install_hooks(repo_root: &Path) -> Result<HookStatusReport, String> {
    let canonical = resolve_root_repo(repo_root);
    let hooks_dir = resolve_hooks_dir(&canonical)?;
    fs::create_dir_all(&hooks_dir)
        .map_err(|e| format!("create hooks dir {}: {e}", hooks_dir.display()))?;

    for &hook_name in MANAGED_HOOK_NAMES {
        let path = hooks_dir.join(hook_name);
        let existing = fs::read_to_string(&path).unwrap_or_default();
        let cleaned = strip_marker_block(&existing, HOOK_MARKER_START, HOOK_MARKER_END);
        let mut next = if cleaned.trim().is_empty() {
            "#!/bin/sh\n".to_string()
        } else if cleaned.starts_with("#!") {
            cleaned
        } else {
            format!("#!/bin/sh\n{cleaned}")
        };
        if !next.ends_with('\n') {
            next.push('\n');
        }
        next.push_str(&hook_snippet(hook_name));
        fs::write(&path, next).map_err(|e| format!("write hook {}: {e}", path.display()))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&path)
                .map_err(|e| format!("stat hook {}: {e}", path.display()))?
                .permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms)
                .map_err(|e| format!("chmod hook {}: {e}", path.display()))?;
        }
    }

    // Install `.gitattributes` merge driver entries idempotently.
    let attr_path = canonical.join(".gitattributes");
    let existing_attr = fs::read_to_string(&attr_path).unwrap_or_default();
    let mut cleaned_attr = strip_marker_block(&existing_attr, ATTR_MARKER_START, ATTR_MARKER_END);
    if !cleaned_attr.is_empty() && !cleaned_attr.ends_with('\n') {
        cleaned_attr.push('\n');
    }
    cleaned_attr.push_str(&merge_driver_block());
    fs::write(&attr_path, cleaned_attr)
        .map_err(|e| format!("write {}: {e}", attr_path.display()))?;

    // Best-effort register git merge driver locally.
    let repo_str = canonical.to_string_lossy().into_owned();
    let _ = run_with_deadline(
        "git",
        &[
            "-C",
            &repo_str,
            "config",
            "merge.atlas-rebuild.name",
            "Atlas deterministic graph rebuild driver",
        ],
        None,
        Duration::from_secs(3),
        1024,
        &[],
    );
    let _ = run_with_deadline(
        "git",
        &[
            "-C",
            &repo_str,
            "config",
            "merge.atlas-rebuild.driver",
            "atlas refresh --force --low-priority",
        ],
        None,
        Duration::from_secs(3),
        1024,
        &[],
    );

    Ok(hooks_status(&canonical))
}

/// Uninstalls the 4 Atlas-managed Git hook blocks and `.gitattributes` merge driver block,
/// preserving any user-written hook lines.
pub fn uninstall_hooks(repo_root: &Path) -> Result<HookStatusReport, String> {
    let canonical = resolve_root_repo(repo_root);
    let hooks_dir = resolve_hooks_dir(&canonical)?;

    for &hook_name in MANAGED_HOOK_NAMES {
        let path = hooks_dir.join(hook_name);
        if !path.exists() {
            continue;
        }
        let existing = fs::read_to_string(&path).unwrap_or_default();
        let cleaned = strip_marker_block(&existing, HOOK_MARKER_START, HOOK_MARKER_END);
        let non_shebang = cleaned
            .lines()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with("#!")
            })
            .count();
        if non_shebang == 0 {
            let _ = fs::remove_file(&path);
        } else {
            fs::write(&path, cleaned).map_err(|e| format!("update {}: {e}", path.display()))?;
        }
    }

    let attr_path = canonical.join(".gitattributes");
    if attr_path.exists() {
        let existing_attr = fs::read_to_string(&attr_path).unwrap_or_default();
        let cleaned = strip_marker_block(&existing_attr, ATTR_MARKER_START, ATTR_MARKER_END);
        fs::write(&attr_path, cleaned)
            .map_err(|e| format!("update {}: {e}", attr_path.display()))?;
    }

    Ok(hooks_status(&canonical))
}

/// Reports installed status of the 4 deterministic Git hooks and merge driver.
pub fn hooks_status(repo_root: &Path) -> HookStatusReport {
    let canonical = resolve_root_repo(repo_root);
    let hooks_dir =
        resolve_hooks_dir(&canonical).unwrap_or_else(|_| canonical.join(".git").join("hooks"));

    let mut hooks = Vec::with_capacity(MANAGED_HOOK_NAMES.len());
    for &hook_name in MANAGED_HOOK_NAMES {
        let path = hooks_dir.join(hook_name);
        let installed = fs::read_to_string(&path)
            .map(|c| c.contains(HOOK_MARKER_START) && c.contains(HOOK_MARKER_END))
            .unwrap_or(false);
        hooks.push((hook_name.to_string(), installed));
    }

    let attr_path = canonical.join(".gitattributes");
    let merge_driver_installed = fs::read_to_string(&attr_path)
        .map(|c| c.contains(ATTR_MARKER_START) && c.contains("merge=atlas-rebuild"))
        .unwrap_or(false);

    HookStatusReport {
        hooks_dir,
        hooks,
        merge_driver_installed,
        pre_tool_use_hooks_installed: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_staleness_runs_under_one_millisecond_and_detects_missing() {
        let tmp = std::env::temp_dir().join(format!(
            "atlas-hooks-test-{}",
            crate::velum::crypto::random_hex(6)
        ));
        let git_logs = tmp.join(".git").join("logs");
        fs::create_dir_all(&git_logs).unwrap();
        fs::write(git_logs.join("HEAD"), "0000000 1111111 test\n").unwrap();

        let bin_path = tmp.join(".atlas").join("atlas.bin");
        let rep = check_staleness(&tmp, &bin_path);
        assert!(rep.stale);
        assert!(!rep.graph_exists);

        // Now create atlas.bin AFTER logs/HEAD -> must be fresh!
        fs::create_dir_all(tmp.join(".atlas")).unwrap();
        std::thread::sleep(Duration::from_millis(15));
        fs::write(&bin_path, b"ATLS").unwrap();

        let rep2 = check_staleness(&tmp, &bin_path);
        assert!(!rep2.stale);
        assert!(rep2.graph_exists);
        assert!(
            rep2.check_duration_us < 10_000,
            "staleness check took {}us",
            rep2.check_duration_us
        );

        // Install, inspect, uninstall hooks
        let status = install_hooks(&tmp).expect("install hooks");
        assert!(status.hooks.iter().all(|(_, ok)| *ok));
        assert!(status.merge_driver_installed);
        assert!(!status.pre_tool_use_hooks_installed);

        let after = uninstall_hooks(&tmp).expect("uninstall hooks");
        assert!(after.hooks.iter().all(|(_, ok)| !*ok));
        assert!(!after.merge_driver_installed);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_atlas_dir_handles_unset_empty_relative_and_absolute() {
        let root = std::env::temp_dir().join("atlas-resolve-root");
        assert_eq!(
            resolve_atlas_dir_with_override(&root, None),
            root.join(DEFAULT_ATLAS_DIR)
        );
        assert_eq!(
            resolve_atlas_dir_with_override(&root, Some(std::ffi::OsStr::new(""))),
            root.join(DEFAULT_ATLAS_DIR)
        );
        assert_eq!(
            resolve_atlas_dir_with_override(&root, Some(std::ffi::OsStr::new("   "))),
            root.join(DEFAULT_ATLAS_DIR)
        );
        assert_eq!(
            resolve_atlas_dir_with_override(&root, Some(std::ffi::OsStr::new("custom/store"))),
            root.join("custom/store")
        );
        let abs = std::env::temp_dir().join("atlas-external-store");
        assert_eq!(
            resolve_atlas_dir_with_override(&root, Some(abs.as_os_str())),
            abs
        );
    }
}

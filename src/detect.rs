//! Corpus detection, `.gitignore`/`.atlasignore`/`.atlasrc` matching, 3-stage sensitive
//! file filtering, symlink escape protection, and linked git worktree exclusion.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use crate::git_exec::{global_excludes_file, run_git_readonly};
use crate::velum::json::JsonValue;

/// Default maximum size for text/code source files (2 MiB).
pub const DEFAULT_MAX_TEXT_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum size for binary multimodal / SCIP files (50 MiB, matches Velum zip cap).
pub const MAX_MULTIMODAL_BYTES: u64 = 50 * 1024 * 1024;

/// A corpus file discovered by [`detect_corpus`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedFile {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub language: String,
    pub modality: String,
    pub size: u64,
    pub mtime_ns: u64,
}

/// Detailed result of corpus detection including how many files were excluded by
/// sensitive-path/content rules and whether git was asked for the file list.
#[derive(Debug, Clone, Default)]
pub struct DetectionReport {
    pub files: Vec<DetectedFile>,
    pub skipped_sensitive: usize,
    pub used_git: bool,
}

/// Strips Windows `\\?\` verbatim prefixes before passing paths to external tools like `git`.
pub(crate) fn plain_path_string(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return rest.to_string();
        }
    }
    raw.into_owned()
}

/// Stage-1 blocked directory names (non-sensitive VCS/build/tool caches, lowercase).
const BLOCKED_NON_SENSITIVE_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".next",
    ".nuxt",
    "dist",
    ".atlas",
    ".atlas-cache",
    ".graphify",
    ".stele-context",
    ".wikifier",
    ".libellus",
    ".mnema",
];

/// Stage-1 blocked sensitive directory names (lowercase).
const BLOCKED_SENSITIVE_DIRS: &[&str] = &[".ssh", ".aws", ".gnupg", ".kube", ".sigillum"];

/// Stage-2 blocked sensitive extensions (lowercase, without leading dot).
const BLOCKED_SECRET_EXTS: &[&str] = &[
    "pem", "key", "p12", "pfx", "jks", "keystore", "kdbx", "pkcs12", "env",
];

/// Stage-2 blocked exact filenames (lowercase).
const BLOCKED_EXACT_NAMES: &[&str] = &[
    ".env",
    ".npmrc",
    ".netrc",
    ".pypirc",
    ".htpasswd",
    "htpasswd",
    "shadow",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
];

/// Returns `true` if `meta` is a symlink or (on Windows) an NTFS reparse point
/// such as a directory junction (`FILE_ATTRIBUTE_REPARSE_POINT`).
pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Resolves the canonical repository or linked-worktree root directory for `path`.
///
/// Each linked git worktree is treated as its own checkout (own files, own HEAD, own graph):
/// walking upward stops at the first directory containing `.git` (whether a directory or a
/// worktree `.git` pointer file). Falls back to `git rev-parse --show-toplevel` when
/// `GIT_DIR`/`GIT_WORK_TREE` are set or no `.git` entry was found.
pub fn resolve_root_repo(path: &Path) -> PathBuf {
    let probe_dir = if path.is_file() {
        path.parent().unwrap_or(path)
    } else {
        path
    };

    if let Some(root) = resolve_via_dot_git_walk(probe_dir) {
        return root;
    }

    if let Some(root) = resolve_via_git_toplevel(probe_dir) {
        return root;
    }

    fs::canonicalize(probe_dir).unwrap_or_else(|_| probe_dir.to_path_buf())
}

fn resolve_via_git_toplevel(dir: &Path) -> Option<PathBuf> {
    let output = run_git_readonly(
        dir,
        &["rev-parse", "--show-toplevel"],
        Duration::from_secs(3),
        16 * 1024,
    )
    .ok()?;
    if output.exit_code != 0 || output.timed_out {
        return None;
    }
    let raw = String::from_utf8(output.stdout).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let top_path = PathBuf::from(trimmed);
    Some(fs::canonicalize(&top_path).unwrap_or(top_path))
}

fn resolve_via_dot_git_walk(start: &Path) -> Option<PathBuf> {
    let mut cur = fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    loop {
        let dot_git = cur.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.is_dir() || meta.is_file() {
                return Some(cur);
            }
        }
        if !cur.pop() {
            return None;
        }
    }
}

/// Checks Stage-1 (directory) and Stage-2 (filename/extension) sensitive path rules.
pub fn is_sensitive_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return false;
    }

    // Stage 1: blocked directory segments
    for seg in &parts[..parts.len().saturating_sub(1)] {
        if is_blocked_dir_name(seg) {
            return true;
        }
    }

    // Stage 2: sensitive filename / extension / keyword patterns
    let filename = parts[parts.len() - 1];
    is_sensitive_filename(filename)
}

/// Returns `true` if `rel_path` matches a secret/credential rule (as opposed to a normal
/// build/VCS/tool directory like `target` or `node_modules`).
fn is_secret_path(rel_path: &str) -> bool {
    let norm = rel_path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return false;
    }
    for seg in &parts[..parts.len().saturating_sub(1)] {
        if is_secret_dir_name(seg) {
            return true;
        }
    }
    is_sensitive_filename(parts[parts.len() - 1])
}

fn is_secret_dir_name(name: &str) -> bool {
    let lower = crate::path_guards::normalize_ntfs_segment(name);
    BLOCKED_SENSITIVE_DIRS.contains(&lower.as_str())
        || lower.contains("secret")
        || lower.contains("credential")
}

fn is_blocked_dir_name(name: &str) -> bool {
    let lower = crate::path_guards::normalize_ntfs_segment(name);
    BLOCKED_NON_SENSITIVE_DIRS.contains(&lower.as_str()) || is_secret_dir_name(&lower)
}

fn is_sensitive_filename(filename: &str) -> bool {
    let lower = crate::path_guards::normalize_ntfs_segment(filename);
    if BLOCKED_EXACT_NAMES.contains(&lower.as_str()) {
        return true;
    }
    if lower.starts_with(".env")
        || lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
        || lower.starts_with("id_ecdsa")
        || lower.starts_with("id_dsa")
    {
        return true;
    }
    if lower.contains("secret") || lower.contains("credential") {
        return true;
    }
    if let Some(ext) = Path::new(&lower).extension().and_then(OsStr::to_str) {
        if BLOCKED_SECRET_EXTS.contains(&ext) {
            return true;
        }
    }
    false
}

/// Maps a relative file path to `(language, modality)` if Atlas supports extracting it.
pub fn detect_language_and_modality(rel_path: &str) -> Option<(&'static str, &'static str)> {
    let norm = rel_path.replace('\\', "/");
    let lower = norm.to_ascii_lowercase();
    let filename = norm.rsplit('/').next().unwrap_or(&norm);
    let lower_name = filename.to_ascii_lowercase();

    // MCP configuration files
    if lower_name == ".mcp.json"
        || lower_name == "mcp.json"
        || lower_name == "claude_desktop_config.json"
    {
        return Some(("mcp_config", "config"));
    }

    // SCIP index files
    if lower_name.ends_with(".scip.json")
        || lower_name == "scip.json"
        || lower_name.ends_with(".scip")
    {
        return Some(("scip", "scip"));
    }

    // Package / workspace / CI manifests
    if lower_name == "cargo.toml"
        || lower_name == "package.json"
        || lower_name == "pyproject.toml"
        || lower_name == "go.mod"
        || lower_name == "pom.xml"
    {
        return Some(("manifest", "manifest"));
    }
    if (lower.starts_with(".github/workflows/") || lower.contains("/.github/workflows/"))
        && (lower_name.ends_with(".yml") || lower_name.ends_with(".yaml"))
    {
        return Some(("manifest", "manifest"));
    }

    let ext = Path::new(&lower_name).extension().and_then(OsStr::to_str)?;
    match ext {
        // 12 Tier-1 code languages (+ SFC frontends)
        "rs" => Some(("rust", "code")),
        "py" | "pyi" => Some(("python", "code")),
        "ts" | "tsx" | "mts" | "cts" => Some(("typescript", "code")),
        "js" | "jsx" | "mjs" | "cjs" => Some(("javascript", "code")),
        "vue" => Some(("vue", "code")),
        "svelte" => Some(("svelte", "code")),
        "astro" => Some(("astro", "code")),
        "go" => Some(("go", "code")),
        "java" => Some(("java", "code")),
        "c" | "h" => Some(("c", "code")),
        "cc" | "cpp" | "cxx" | "hpp" | "hh" | "hxx" => Some(("cpp", "code")),
        "cs" => Some(("csharp", "code")),
        "swift" => Some(("swift", "code")),
        "kt" | "kts" => Some(("kotlin", "code")),
        "rb" => Some(("ruby", "code")),
        "php" => Some(("php", "code")),
        "sh" | "bash" | "zsh" => Some(("bash", "code")),
        // COBOL / mainframe (including DB2 `.sqb`/`.pco` and DCLGEN `.dcl` copybooks)
        "cob" | "cbl" | "cpy" | "cobol" | "pco" | "sqb" | "dcl" => Some(("cobol", "code")),
        // Structured modalities
        "sql" | "ddl" | "dml" | "psql" => Some(("sql", "sql")),
        "tf" | "tfvars" | "hcl" => Some(("terraform", "infra")),
        "md" | "markdown" | "mdx" => Some(("markdown", "docs")),
        // Multimodal documents
        "docx" => Some(("docx", "multimodal")),
        "xlsx" => Some(("xlsx", "multimodal")),
        "pdf" => Some(("pdf", "multimodal")),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct IgnoreRule {
    base_dir: String,
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
    has_slash: bool,
}

impl IgnoreRule {
    fn parse(base_dir: &str, raw_line: &str) -> Option<Self> {
        let trimmed = raw_line.trim_end_matches(['\r', '\n']).trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return None;
        }
        let (negated, mut pat) = if let Some(rest) = trimmed.strip_prefix('!') {
            (true, rest)
        } else {
            (false, trimmed)
        };
        let dir_only = pat.ends_with('/');
        if dir_only {
            pat = pat.trim_end_matches('/');
        }
        if pat.is_empty() {
            return None;
        }
        let anchored = pat.starts_with('/');
        if anchored {
            pat = pat.trim_start_matches('/');
        }
        let has_slash = pat.contains('/');
        Some(Self {
            base_dir: base_dir.to_string(),
            pattern: pat.to_string(),
            negated,
            dir_only,
            anchored,
            has_slash,
        })
    }

    fn matches(&self, rel_path: &str, is_dir: bool) -> bool {
        if self.dir_only && !is_dir {
            // Also ignore anything inside an ignored directory by checking prefix components.
            let candidate = self.strip_base(rel_path);
            let Some(rel) = candidate else {
                return false;
            };
            let parts: Vec<&str> = rel.split('/').collect();
            for depth in 1..parts.len() {
                let prefix = parts[..depth].join("/");
                if self.match_rel(&prefix) {
                    return true;
                }
            }
            return false;
        }
        let Some(rel) = self.strip_base(rel_path) else {
            return false;
        };
        self.match_rel(rel)
    }

    fn strip_base<'a>(&self, rel_path: &'a str) -> Option<&'a str> {
        if self.base_dir.is_empty() {
            Some(rel_path)
        } else {
            let prefix = format!("{}/", self.base_dir);
            rel_path.strip_prefix(&prefix)
        }
    }

    fn match_rel(&self, rel: &str) -> bool {
        if self.anchored || self.has_slash {
            glob_match(&self.pattern, rel)
        } else {
            let basename = rel.rsplit('/').next().unwrap_or(rel);
            glob_match(&self.pattern, basename) || glob_match(&self.pattern, rel)
        }
    }
}

/// Pure-`std` glob matcher supporting `*`, `?`, and `**`.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_dp(&p, &t)
}

fn glob_match_dp(p: &[char], t: &[char]) -> bool {
    let plen = p.len();
    let tlen = t.len();
    // Memoized iterative DP on (pi, ti) bounded safely for path lengths.
    if plen > 512 || tlen > 2048 {
        return false;
    }
    let mut dp = vec![vec![false; tlen + 1]; plen + 1];
    dp[plen][tlen] = true;

    for pi in (0..plen).rev() {
        for ti in (0..=tlen).rev() {
            let is_double_star = p[pi] == '*' && pi + 1 < plen && p[pi + 1] == '*';
            if is_double_star {
                // `**` matches zero or more of any char (including `/`), and `**/` matches empty too.
                let mut ok = dp[pi + 2][ti];
                if !ok && pi + 2 < plen && p[pi + 2] == '/' {
                    ok = dp[pi + 3][ti];
                }
                if !ok && ti < tlen {
                    ok = dp[pi][ti + 1];
                }
                dp[pi][ti] = ok;
            } else if p[pi] == '*' {
                // Single `*` matches zero or more non-`/` characters.
                let mut ok = dp[pi + 1][ti];
                if !ok && ti < tlen && t[ti] != '/' {
                    ok = dp[pi][ti + 1];
                }
                dp[pi][ti] = ok;
            } else if p[pi] == '?' {
                dp[pi][ti] = ti < tlen && t[ti] != '/' && dp[pi + 1][ti + 1];
            } else {
                dp[pi][ti] = ti < tlen && p[pi] == t[ti] && dp[pi + 1][ti + 1];
            }
        }
    }
    dp[0][0]
}

struct AtlasRcConfig {
    ignore_rules: Vec<IgnoreRule>,
    max_text_bytes: u64,
    max_files_override: Option<usize>,
}

impl Default for AtlasRcConfig {
    fn default() -> Self {
        Self {
            ignore_rules: Vec::new(),
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            max_files_override: None,
        }
    }
}

fn load_ignore_file(path: &Path, base_dir: &str, rules: &mut Vec<IgnoreRule>) {
    if let Ok(content) = fs::read_to_string(path) {
        let clean = content.strip_prefix('\u{FEFF}').unwrap_or(&content);
        for line in clean.lines() {
            if let Some(rule) = IgnoreRule::parse(base_dir, line) {
                rules.push(rule);
            }
        }
    }
}

/// Hard ceiling for `.atlasrc` `max_file_bytes` overrides (cannot exceed 2 MiB default limit).
pub const HARD_MAX_TEXT_BYTES: u64 = DEFAULT_MAX_TEXT_BYTES;

fn load_atlasrc(root: &Path) -> AtlasRcConfig {
    let mut cfg = AtlasRcConfig::default();
    let rc_path = root.join(".atlasrc");
    let Ok(raw) = fs::read_to_string(&rc_path) else {
        return cfg;
    };
    let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw).trim();
    if trimmed.starts_with('{') {
        if let Ok(val) = JsonValue::parse(trimmed) {
            if let Some(arr) = val.get("ignore").and_then(JsonValue::as_array) {
                for item in arr {
                    if let Some(pat) = item.as_str() {
                        if let Some(rule) = IgnoreRule::parse("", pat) {
                            cfg.ignore_rules.push(rule);
                        }
                    }
                }
            }
            if let Some(max_b) = val.get("max_file_bytes").and_then(JsonValue::as_u64) {
                if max_b > 0 {
                    cfg.max_text_bytes = max_b.min(HARD_MAX_TEXT_BYTES);
                }
            }
            if let Some(max_f) = val.get("max_files").and_then(JsonValue::as_u64) {
                if max_f > 0 {
                    cfg.max_files_override = Some(max_f as usize);
                }
            }
            return cfg;
        }
    }

    for line in trimmed.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "max_file_bytes" => {
                    if let Ok(n) = val.parse::<u64>() {
                        if n > 0 {
                            cfg.max_text_bytes = n.min(HARD_MAX_TEXT_BYTES);
                        }
                    }
                    continue;
                }
                "max_files" => {
                    if let Ok(n) = val.parse::<usize>() {
                        if n > 0 {
                            cfg.max_files_override = Some(n);
                        }
                    }
                    continue;
                }
                "ignore" => {
                    if let Some(rule) = IgnoreRule::parse("", val) {
                        cfg.ignore_rules.push(rule);
                    }
                    continue;
                }
                _ => {}
            }
        }
        if let Some(rule) = IgnoreRule::parse("", l) {
            cfg.ignore_rules.push(rule);
        }
    }
    cfg
}

fn is_ignored(rules: &[IgnoreRule], rel_path: &str, is_dir: bool) -> bool {
    let mut ignored = false;
    for rule in rules {
        if rule.matches(rel_path, is_dir) {
            ignored = !rule.negated;
        }
    }
    ignored
}

/// Returns `true` if `rel_path` (under `root`) is excluded by `.gitignore`, `.git/info/exclude`,
/// `.atlasignore`, or `.atlasrc` ignore rules.
pub(crate) fn is_path_ignored(root: &Path, rel_path: &str) -> bool {
    let norm = rel_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    if norm.is_empty() {
        return false;
    }
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let rc = load_atlasrc(&canon_root);
    let mut rules = rc.ignore_rules;
    if let Some(global_ex) = global_excludes_file() {
        load_ignore_file(&global_ex, "", &mut rules);
    }
    load_ignore_file(&canon_root.join(".git/info/exclude"), "", &mut rules);
    load_ignore_file(&canon_root.join(".gitignore"), "", &mut rules);
    load_ignore_file(&canon_root.join(".atlasignore"), "", &mut rules);
    if is_ignored(&rules, &norm, false) {
        return true;
    }
    if let Some((dir, _)) = norm.rsplit_once('/') {
        if is_ignored(&rules, dir, true) {
            return true;
        }
    }
    if resolve_via_dot_git_walk(&canon_root).is_some() {
        if let Ok(out) = run_git_readonly(
            &canon_root,
            &["check-ignore", "-q", "--", &norm],
            Duration::from_secs(2),
            4096,
        ) {
            if out.exit_code == 0 && !out.timed_out {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage3Outcome {
    Ok,
    Binary,
    SensitiveKey,
}

/// Stage-3 content check: rejects binary text files (NUL bytes / high control ratio)
/// and files containing embedded PEM private key blocks.
fn stage3_check_text_content(path: &Path) -> Stage3Outcome {
    let Ok(mut f) = fs::File::open(path) else {
        return Stage3Outcome::Binary;
    };
    let mut buf = [0u8; 8192];
    let n = match f.read(&mut buf) {
        Ok(n) => n,
        Err(_) => return Stage3Outcome::Binary,
    };
    let sample = &buf[..n];
    if sample.is_empty() {
        return Stage3Outcome::Ok;
    }
    // Binary check: NUL byte anywhere in first 8 KiB
    if sample.contains(&0) {
        return Stage3Outcome::Binary;
    }
    let mut ctrl_count = 0usize;
    for &b in sample {
        if b < 0x20 && b != b'\t' && b != b'\n' && b != b'\r' && b != 0x0c {
            ctrl_count += 1;
        }
    }
    if ctrl_count * 10 > sample.len() * 3 {
        return Stage3Outcome::Binary;
    }
    // Stage-3 sensitive content check: PEM private key block
    if contains_bytes(sample, b"-----BEGIN ") && contains_bytes(sample, b"PRIVATE KEY-----") {
        return Stage3Outcome::SensitiveKey;
    }
    Stage3Outcome::Ok
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn is_linked_worktree_dir(dir: &Path) -> bool {
    let dot_git = dir.join(".git");
    match fs::symlink_metadata(&dot_git) {
        Ok(meta) => meta.is_file(),
        Err(_) => false,
    }
}

fn mtime_ns_from_meta(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

/// Walks `root` deterministically and returns all supported, non-ignored, non-sensitive
/// corpus files up to `max_files` (if `max_files > 0`).
pub fn detect_corpus(root: &Path, max_files: usize) -> Result<Vec<DetectedFile>, String> {
    detect_corpus_report(root, max_files).map(|r| r.files)
}

/// Fast file count estimate for `atlas_build` cost reporting (skips Stage-3 content reads).
pub fn estimate_corpus_files(root: &Path, max_files: usize) -> Result<usize, String> {
    detect_corpus_inner(root, max_files, false).map(|r| r.files.len())
}

/// Walks `root` deterministically, honoring git ignore rules via `git ls-files` inside a git
/// repository, and returns both discovered files and the count of sensitive paths skipped.
pub fn detect_corpus_report(root: &Path, max_files: usize) -> Result<DetectionReport, String> {
    detect_corpus_inner(root, max_files, true)
}

fn git_list_corpus_paths(canon_root: &Path) -> Option<Vec<String>> {
    // Only spawn git if `canon_root` is inside a git checkout/worktree.
    resolve_via_dot_git_walk(canon_root)?;
    let out = run_git_readonly(
        canon_root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
        Duration::from_secs(30),
        32 * 1024 * 1024,
    )
    .ok()?;
    if out.exit_code != 0 || out.timed_out {
        return None;
    }
    let mut paths: Vec<String> = out
        .stdout
        .split(|&b| b == 0)
        .filter(|raw| !raw.is_empty())
        .map(|raw| {
            String::from_utf8_lossy(raw)
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect();
    paths.sort();
    paths.dedup();
    Some(paths)
}

fn load_atlasignore_chain(
    canon_root: &Path,
    rel_dir: &str,
    cache: &mut HashMap<String, Vec<IgnoreRule>>,
) -> Vec<IgnoreRule> {
    let mut rules = Vec::new();
    let mut cur = String::new();
    let segments: Vec<&str> = if rel_dir.is_empty() {
        Vec::new()
    } else {
        rel_dir.split('/').collect()
    };
    for seg in segments {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        let dir_rules = cache.entry(cur.clone()).or_insert_with(|| {
            let mut v = Vec::new();
            load_ignore_file(&canon_root.join(&cur).join(".atlasignore"), &cur, &mut v);
            v
        });
        rules.extend(dir_rules.iter().cloned());
    }
    rules
}

fn has_nested_worktree_ancestor(
    canon_root: &Path,
    rel_dir: &str,
    cache: &mut HashMap<String, bool>,
) -> bool {
    if rel_dir.is_empty() {
        return false;
    }
    let mut cur = String::new();
    for seg in rel_dir.split('/') {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(seg);
        let is_wt = *cache
            .entry(cur.clone())
            .or_insert_with(|| is_linked_worktree_dir(&canon_root.join(&cur)));
        if is_wt {
            return true;
        }
    }
    false
}

fn detect_corpus_inner(
    root: &Path,
    max_files: usize,
    check_stage3: bool,
) -> Result<DetectionReport, String> {
    if !root.exists() {
        return Err(format!("corpus root does not exist: {}", root.display()));
    }
    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("failed to canonicalize root {}: {e}", root.display()))?;
    if !canon_root.is_dir() {
        return Err(format!(
            "corpus root is not a directory: {}",
            canon_root.display()
        ));
    }

    let rc = load_atlasrc(&canon_root);
    let effective_max_files = match (max_files, rc.max_files_override) {
        (0, Some(rc_max)) => rc_max,
        (m, Some(rc_max)) => m.min(rc_max),
        (m, None) => m,
    };

    let canon_atlas = fs::canonicalize(crate::hooks::resolve_atlas_dir(&canon_root))
        .ok()
        .filter(|p| p != &canon_root && p.starts_with(&canon_root));

    // Inside a git repository, ask git which files are tracked or non-ignored so `.gitignore`,
    // `.git/info/exclude`, and global `core.excludesFile` are all honored automatically.
    if let Some(git_paths) = git_list_corpus_paths(&canon_root) {
        let mut base_rules = rc.ignore_rules;
        if let Some(global_ex) = global_excludes_file() {
            load_ignore_file(&global_ex, "", &mut base_rules);
        }
        load_ignore_file(&canon_root.join(".atlasignore"), "", &mut base_rules);
        let mut sub_ignore_cache: HashMap<String, Vec<IgnoreRule>> = HashMap::new();
        let mut wt_cache: HashMap<String, bool> = HashMap::new();

        let mut files: Vec<DetectedFile> = Vec::new();
        let mut skipped_sensitive = 0usize;

        for rel_path in git_paths {
            if effective_max_files > 0 && files.len() >= effective_max_files {
                break;
            }

            // Stage-1 & Stage-2 sensitive path check (distinguish secrets from normal build dirs).
            if is_secret_path(&rel_path) {
                skipped_sensitive += 1;
                continue;
            }
            if is_sensitive_path(&rel_path) {
                continue;
            }

            let rel_dir = rel_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            if has_nested_worktree_ancestor(&canon_root, rel_dir, &mut wt_cache) {
                continue;
            }

            // Apply `.atlasrc` and `.atlasignore` rules.
            let mut active_rules = base_rules.clone();
            if !rel_dir.is_empty() {
                active_rules.extend(load_atlasignore_chain(
                    &canon_root,
                    rel_dir,
                    &mut sub_ignore_cache,
                ));
            }
            if !active_rules.is_empty() {
                // Also check ancestor directory ignore rules.
                let mut dir_ignored = false;
                if !rel_dir.is_empty() {
                    let mut cur = String::new();
                    for seg in rel_dir.split('/') {
                        if !cur.is_empty() {
                            cur.push('/');
                        }
                        cur.push_str(seg);
                        if is_ignored(&active_rules, &cur, true) {
                            dir_ignored = true;
                            break;
                        }
                    }
                }
                if dir_ignored || is_ignored(&active_rules, &rel_path, false) {
                    continue;
                }
            }

            let abs = canon_root.join(&rel_path);
            let Ok(sym_meta) = fs::symlink_metadata(&abs) else {
                continue;
            };
            let is_symlink = is_symlink_or_reparse(&sym_meta);
            let (target_path, target_meta) = if is_symlink {
                let Ok(canon_target) = fs::canonicalize(&abs) else {
                    continue;
                };
                if !canon_target.starts_with(&canon_root) {
                    continue;
                }
                let Ok(meta) = fs::metadata(&canon_target) else {
                    continue;
                };
                if let Ok(target_rel) = canon_target.strip_prefix(&canon_root) {
                    let target_rel_str = target_rel.to_string_lossy().replace('\\', "/");
                    if is_secret_path(&target_rel_str) {
                        skipped_sensitive += 1;
                        continue;
                    }
                    if is_sensitive_path(&target_rel_str) {
                        continue;
                    }
                }
                (canon_target, meta)
            } else {
                // Ensure no parent directory symlink escapes canon_root.
                let Ok(canon_file) = fs::canonicalize(&abs) else {
                    continue;
                };
                if !canon_file.starts_with(&canon_root) {
                    continue;
                }
                (canon_file, sym_meta)
            };

            if !target_meta.is_file() {
                continue;
            }
            if let Some(ref ca) = canon_atlas {
                if target_path.starts_with(ca) {
                    continue;
                }
            }

            let Some((language, modality)) = detect_language_and_modality(&rel_path) else {
                continue;
            };

            let size = target_meta.len();
            let is_binary_modality = modality == "multimodal" || modality == "scip";
            let size_limit = if is_binary_modality {
                MAX_MULTIMODAL_BYTES
            } else {
                rc.max_text_bytes
            };
            if size > size_limit {
                continue;
            }

            if check_stage3 && !is_binary_modality {
                match stage3_check_text_content(&target_path) {
                    Stage3Outcome::Ok => {}
                    Stage3Outcome::Binary => continue,
                    Stage3Outcome::SensitiveKey => {
                        skipped_sensitive += 1;
                        continue;
                    }
                }
            }

            let mtime_ns = mtime_ns_from_meta(&target_meta);
            files.push(DetectedFile {
                rel_path,
                abs_path: target_path,
                language: language.to_string(),
                modality: modality.to_string(),
                size,
                mtime_ns,
            });
        }

        return Ok(DetectionReport {
            files,
            skipped_sensitive,
            used_git: true,
        });
    }

    // Fallback filesystem walk when not inside a git repository (or git is unavailable).
    let mut rules = rc.ignore_rules;
    load_ignore_file(&canon_root.join(".git/info/exclude"), "", &mut rules);
    load_ignore_file(&canon_root.join(".gitignore"), "", &mut rules);
    load_ignore_file(&canon_root.join(".atlasignore"), "", &mut rules);

    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();
    visited_dirs.insert(canon_root.clone());
    if let Some(ca) = canon_atlas {
        visited_dirs.insert(ca);
    }

    let mut files: Vec<DetectedFile> = Vec::new();
    let mut skipped_sensitive = 0usize;
    walk_dir(
        &canon_root,
        &canon_root,
        "",
        &mut rules,
        rc.max_text_bytes,
        effective_max_files,
        check_stage3,
        &mut visited_dirs,
        &mut files,
        &mut skipped_sensitive,
    )?;

    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    if effective_max_files > 0 && files.len() > effective_max_files {
        files.truncate(effective_max_files);
    }
    Ok(DetectionReport {
        files,
        skipped_sensitive,
        used_git: false,
    })
}

fn count_files_under_dir(dir: &Path) -> usize {
    let Ok(rd) = fs::read_dir(dir) else {
        return 1;
    };
    let mut count = 0usize;
    for entry in rd.flatten() {
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if is_symlink_or_reparse(&meta) {
            continue;
        }
        if meta.is_file() {
            count += 1;
        } else if meta.is_dir() {
            count += count_files_under_dir(&entry.path());
        }
    }
    count.max(1)
}

#[allow(clippy::too_many_arguments)]
fn walk_dir(
    canon_root: &Path,
    cur_dir: &Path,
    rel_dir: &str,
    rules: &mut Vec<IgnoreRule>,
    max_text_bytes: u64,
    max_files: usize,
    check_stage3: bool,
    visited_dirs: &mut HashSet<PathBuf>,
    out: &mut Vec<DetectedFile>,
    skipped_sensitive: &mut usize,
) -> Result<(), String> {
    if max_files > 0 && out.len() >= max_files {
        return Ok(());
    }
    let saved_rules_len = rules.len();
    if !rel_dir.is_empty() {
        load_ignore_file(&cur_dir.join(".gitignore"), rel_dir, rules);
        load_ignore_file(&cur_dir.join(".atlasignore"), rel_dir, rules);
    }

    let read_dir = match fs::read_dir(cur_dir) {
        Ok(rd) => rd,
        Err(_) => {
            rules.truncate(saved_rules_len);
            return Ok(());
        }
    };

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        entries.push((name, entry.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in entries {
        if max_files > 0 && out.len() >= max_files {
            break;
        }
        let rel_path = if rel_dir.is_empty() {
            name.clone()
        } else {
            format!("{rel_dir}/{name}")
        };

        let sym_meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };

        let is_symlink = is_symlink_or_reparse(&sym_meta);
        let (target_path, target_meta) = if is_symlink {
            let Ok(canon_target) = fs::canonicalize(&path) else {
                continue;
            };
            // Symlink/junction escape guard: target MUST stay inside canonical root.
            if !canon_target.starts_with(canon_root) {
                continue;
            }
            let Ok(meta) = fs::metadata(&canon_target) else {
                continue;
            };
            // Also check resolved relative path for sensitivity.
            if let Ok(target_rel) = canon_target.strip_prefix(canon_root) {
                let target_rel_str = target_rel.to_string_lossy().replace('\\', "/");
                if is_secret_path(&target_rel_str) {
                    *skipped_sensitive += 1;
                    continue;
                }
                if is_sensitive_path(&target_rel_str) {
                    continue;
                }
            }
            (canon_target, meta)
        } else {
            (path.clone(), sym_meta)
        };

        if target_meta.is_dir() {
            // Stage 1: blocked directory filter
            if is_secret_dir_name(&name) {
                *skipped_sensitive += count_files_under_dir(&target_path);
                continue;
            }
            if is_blocked_dir_name(&name) {
                continue;
            }
            if is_ignored(rules, &rel_path, true) {
                continue;
            }
            // Skip nested linked git worktrees located inside the corpus directory.
            if is_linked_worktree_dir(&target_path) {
                continue;
            }
            let Ok(canon_sub) = fs::canonicalize(&target_path) else {
                continue;
            };
            if !canon_sub.starts_with(canon_root) {
                continue;
            }
            if !visited_dirs.insert(canon_sub.clone()) {
                continue;
            }
            walk_dir(
                canon_root,
                &canon_sub,
                &rel_path,
                rules,
                max_text_bytes,
                max_files,
                check_stage3,
                visited_dirs,
                out,
                skipped_sensitive,
            )?;
            continue;
        }

        if !target_meta.is_file() {
            continue;
        }

        // Stage 1 + Stage 2 sensitive path / filename filter
        if is_secret_path(&rel_path) {
            *skipped_sensitive += 1;
            continue;
        }
        if is_sensitive_path(&rel_path) {
            continue;
        }
        if is_ignored(rules, &rel_path, false) {
            continue;
        }

        let Some((language, modality)) = detect_language_and_modality(&rel_path) else {
            continue;
        };

        let size = target_meta.len();
        let is_binary_modality = modality == "multimodal" || modality == "scip";
        let size_limit = if is_binary_modality {
            MAX_MULTIMODAL_BYTES
        } else {
            max_text_bytes
        };
        if size > size_limit {
            continue;
        }

        // Stage 3: binary & embedded private-key content filter for text modalities
        if check_stage3 && !is_binary_modality {
            match stage3_check_text_content(&target_path) {
                Stage3Outcome::Ok => {}
                Stage3Outcome::Binary => continue,
                Stage3Outcome::SensitiveKey => {
                    *skipped_sensitive += 1;
                    continue;
                }
            }
        }

        let mtime_ns = mtime_ns_from_meta(&target_meta);
        out.push(DetectedFile {
            rel_path,
            abs_path: target_path,
            language: language.to_string(),
            modality: modality.to_string(),
            size,
            mtime_ns,
        });
    }

    rules.truncate(saved_rules_len);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::id_hex;
    use std::env;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = env::temp_dir().join(format!("atlas-detect-{tag}-{}", id_hex(6)));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn sensitive_three_stage_filter_blocks_secrets_and_binaries() {
        let tmp = TempDir::new("sensitive");
        let root = tmp.path();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join(".ssh")).unwrap();
        fs::create_dir_all(root.join(".aws")).unwrap();
        fs::create_dir_all(root.join("node_modules/pkg")).unwrap();
        fs::create_dir_all(root.join("target/debug")).unwrap();

        fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(root.join(".env"), "API_KEY=supersecret\n").unwrap();
        fs::write(root.join(".env.local"), "SECRET=123\n").unwrap();
        fs::write(root.join("cert.pem"), "cert").unwrap();
        fs::write(root.join("server.key"), "key").unwrap();
        fs::write(root.join("app_secret_config.rs"), "const X: &str = \"a\";").unwrap();
        fs::write(root.join("db_credentials.py"), "x = 1\n").unwrap();
        fs::write(root.join("id_rsa.pub"), "ssh-rsa AAA").unwrap();
        fs::write(root.join(".ssh/config.rs"), "fn nope() {}").unwrap();
        fs::write(root.join(".aws/creds.rs"), "fn nope() {}").unwrap();
        fs::write(root.join("node_modules/pkg/index.js"), "export {}").unwrap();
        fs::write(root.join("target/debug/out.rs"), "fn nope() {}").unwrap();
        // Stage 3: binary NUL byte in .rs file
        fs::write(root.join("src/binary.rs"), b"fn x() {}\0\0\x01\x02").unwrap();
        // Stage 3: PEM private key embedded in a normal-named file
        fs::write(
            root.join("src/leaked.txt.rs"),
            [
                "-----BEGIN RSA ",
                "PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA ",
                "PRIVATE KEY-----\n",
            ]
            .concat(),
        )
        .unwrap();

        let detected = detect_corpus(root, 0).unwrap();
        let rels: Vec<&str> = detected.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(rels, vec!["src/main.rs"]);
    }

    #[test]
    fn gitignore_atlasignore_atlasrc_and_worktree_exclusion() {
        let tmp = TempDir::new("ignore-wt");
        let root = tmp.path();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("generated")).unwrap();
        fs::create_dir_all(root.join("wt_checkout/src")).unwrap();

        fs::write(root.join(".gitignore"), "generated/\n*.tmp.rs\n").unwrap();
        fs::write(root.join(".atlasignore"), "src/skip_me.rs\n").unwrap();
        fs::write(
            root.join(".atlasrc"),
            r#"{"ignore": ["src/rc_skip.py"], "max_file_bytes": 100}"#,
        )
        .unwrap();

        fs::write(root.join("src/keep.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(root.join("src/skip_me.rs"), "pub fn no() {}\n").unwrap();
        fs::write(root.join("src/rc_skip.py"), "def no(): pass\n").unwrap();
        fs::write(root.join("src/big.rs"), "a".repeat(250)).unwrap();
        fs::write(root.join("generated/gen.rs"), "pub fn g() {}\n").unwrap();
        fs::write(root.join("src/foo.tmp.rs"), "pub fn t() {}\n").unwrap();

        // Linked worktree inside repo: `.git` is a regular file pointing to gitdir.
        fs::write(
            root.join("wt_checkout/.git"),
            "gitdir: ../.git/worktrees/wt_checkout\n",
        )
        .unwrap();
        fs::write(root.join("wt_checkout/src/dup.rs"), "pub fn dup() {}\n").unwrap();

        let detected = detect_corpus(root, 0).unwrap();
        let rels: Vec<&str> = detected.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(rels, vec!["src/keep.rs"]);
    }

    #[test]
    fn resolve_root_repo_keeps_linked_worktree_as_its_own_checkout() {
        let tmp = TempDir::new("worktree-root");
        let main_repo = tmp.path().join("main-repo");
        let wt_gitdir = main_repo.join(".git/worktrees/feature-a");
        let wt_checkout = tmp.path().join("feature-a-wt");
        let wt_nested = wt_checkout.join("src/sub");

        fs::create_dir_all(&wt_gitdir).unwrap();
        fs::create_dir_all(&wt_nested).unwrap();
        fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();
        fs::write(
            wt_checkout.join(".git"),
            format!("gitdir: {}\n", wt_gitdir.display()),
        )
        .unwrap();

        let expected = fs::canonicalize(&wt_checkout).unwrap();
        assert_eq!(resolve_root_repo(&wt_checkout), expected);
        assert_eq!(resolve_root_repo(&wt_nested), expected);
    }

    #[test]
    fn sensitive_filter_reports_skipped_sensitive_count() {
        let tmp = TempDir::new("sensitive-count");
        let root = tmp.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("secrets")).unwrap();
        fs::write(root.join("src/main.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(root.join("src/secret_store.rs"), "pub fn s() {}\n").unwrap();
        fs::write(root.join("secrets/api.rs"), "pub fn k() {}\n").unwrap();
        fs::write(
            root.join("src/embedded.rs"),
            "// -----BEGIN RSA PRIVATE KEY-----\n",
        )
        .unwrap();

        let report = detect_corpus_report(root, 0).unwrap();
        let rels: Vec<&str> = report.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(rels, vec!["src/main.rs"]);
        assert_eq!(report.skipped_sensitive, 3);
    }

    #[cfg(unix)]
    #[test]
    fn blocks_symlink_escaping_root() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new("symlink");
        let root = tmp.path().join("repo");
        let outside = tmp.path().join("outside.rs");
        fs::create_dir_all(&root).unwrap();
        fs::write(&outside, "pub fn escaped() {}\n").unwrap();
        fs::write(root.join("inside.rs"), "pub fn inside() {}\n").unwrap();
        symlink(&outside, root.join("link_escape.rs")).unwrap();

        let detected = detect_corpus(&root, 0).unwrap();
        let rels: Vec<&str> = detected.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(rels, vec!["inside.rs"]);
    }
}

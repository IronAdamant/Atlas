//! Multi-tier checkout-portable content-hashed extraction cache.
//!
//! Stores `stat-index.json` with `$atlas-root$` relative path normalization,
//! per-file `(mtime_ns, size, sha256)` fast-path metadata, and content-addressed
//! `ExtractedUnit` JSON entries written atomically with automatic stale `.tmp`/`.pending` cleanup.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::graph::atomic_write_bytes;
use crate::types::{Confidence, ExtractedUnit, NodeKind, RawEdge, RawHyperedge, RawNode};
use crate::velum::crypto::sha256_hex;
use crate::velum::json::JsonValue;

/// Portable checkout root placeholder used inside cached paths.
pub const ATLAS_ROOT_TOKEN: &str = "$atlas-root$";

/// Per-file fast stat-index entry keyed by tier + normalized relative path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatEntry {
    pub rel_path: String,
    pub mtime_ns: u64,
    pub size: u64,
    pub sha256: String,
    pub tier: String,
}

/// Checkout-portable multi-tier extraction cache backed by `stat-index.json` and `units/`.
#[derive(Debug, Clone)]
pub struct AtlasCache {
    cache_dir: PathBuf,
    units_dir: PathBuf,
    index: BTreeMap<String, StatEntry>,
}

/// Normalize a path relative to `repo_root` into a portable `$atlas-root$/...` string using `/`.
pub fn normalize_root_path(repo_root: &Path, path: &Path) -> String {
    let stripped = match path.strip_prefix(repo_root) {
        Ok(rel) => rel,
        Err(_) => {
            if let (Ok(canon_root), Ok(canon_path)) =
                (fs::canonicalize(repo_root), fs::canonicalize(path))
            {
                if let Ok(rel) = canon_path.strip_prefix(&canon_root) {
                    return format_portable_rel(rel);
                }
            }
            path
        }
    };
    format_portable_rel(stripped)
}

fn format_portable_rel(rel: &Path) -> String {
    let s = rel.to_string_lossy().replace('\\', "/");
    let trimmed = s
        .strip_prefix(ATLAS_ROOT_TOKEN)
        .unwrap_or(&s)
        .trim_start_matches("./")
        .trim_start_matches('/');
    if trimmed.is_empty() {
        ATLAS_ROOT_TOKEN.to_string()
    } else {
        format!("{ATLAS_ROOT_TOKEN}/{trimmed}")
    }
}

fn normalize_rel_str(rel_path: &str) -> String {
    let slash = rel_path.replace('\\', "/");
    let trimmed = slash
        .strip_prefix(ATLAS_ROOT_TOKEN)
        .unwrap_or(&slash)
        .trim_start_matches("./")
        .trim_start_matches('/');
    if trimmed.is_empty() {
        ATLAS_ROOT_TOKEN.to_string()
    } else {
        format!("{ATLAS_ROOT_TOKEN}/{trimmed}")
    }
}

fn strip_root_token(portable: &str) -> String {
    let slash = portable.replace('\\', "/");
    slash
        .strip_prefix(ATLAS_ROOT_TOKEN)
        .unwrap_or(&slash)
        .trim_start_matches('/')
        .to_string()
}

/// Resolve a `$atlas-root$/...` portable path back against `repo_root`.
pub fn denormalize_root_path(repo_root: &Path, portable: &str) -> PathBuf {
    let rel = strip_root_token(portable);
    if rel.is_empty() {
        repo_root.to_path_buf()
    } else {
        repo_root.join(rel)
    }
}

fn index_key(tier: &str, portable_rel: &str) -> String {
    format!("{tier}::{portable_rel}")
}

fn sanitize_tier(tier: &str) -> String {
    let cleaned: String = tier
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "ast".to_string()
    } else {
        cleaned
    }
}

impl AtlasCache {
    /// Open or initialize a cache directory, automatically cleaning stale `.tmp`/`.pending` files.
    pub fn open(cache_dir: &Path) -> Result<Self, String> {
        let units_dir = cache_dir.join("units");
        fs::create_dir_all(&units_dir).map_err(|e| {
            format!(
                "failed to create atlas cache dir '{}': {e}",
                units_dir.display()
            )
        })?;
        let _ = Self::cleanup_stale_temps(cache_dir);

        let mut index = BTreeMap::new();
        let idx_path = cache_dir.join("stat-index.json");
        if idx_path.exists() {
            if let Ok(raw) = fs::read_to_string(&idx_path) {
                if let Ok(val) = JsonValue::parse(&raw) {
                    if let Some(entries) = val.get("entries").and_then(JsonValue::as_array) {
                        for item in entries {
                            let rel_path = item
                                .get("rel_path")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_string();
                            let mtime_ns = item
                                .get("mtime_ns")
                                .and_then(JsonValue::as_u64)
                                .unwrap_or(0);
                            let size = item.get("size").and_then(JsonValue::as_u64).unwrap_or(0);
                            let sha256 = item
                                .get("sha256")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("")
                                .to_string();
                            let tier = item
                                .get("tier")
                                .and_then(JsonValue::as_str)
                                .unwrap_or("ast")
                                .to_string();
                            if !rel_path.is_empty() && !sha256.is_empty() {
                                let norm = normalize_rel_str(&rel_path);
                                index.insert(
                                    index_key(&tier, &norm),
                                    StatEntry {
                                        rel_path: norm,
                                        mtime_ns,
                                        size,
                                        sha256,
                                        tier,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            cache_dir: cache_dir.to_path_buf(),
            units_dir,
            index,
        })
    }

    /// Remove stale `.tmp` and `.pending` files inside `cache_dir` and `cache_dir/units`.
    pub fn cleanup_stale_temps(cache_dir: &Path) -> usize {
        let mut removed = 0usize;
        for dir in [cache_dir.to_path_buf(), cache_dir.join("units")] {
            let Ok(read) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in read.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().into_owned();
                let is_temp = name.ends_with(".tmp")
                    || name.ends_with(".pending")
                    || name.contains(".tmp.")
                    || name.contains(".pending.");
                if is_temp && fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
            }
        }
        removed
    }

    /// Number of indexed entries currently held in `stat-index.json`.
    pub fn entry_count(&self) -> usize {
        self.index.len()
    }

    fn unit_path(&self, tier: &str, sha256: &str) -> PathBuf {
        let safe_tier = sanitize_tier(tier);
        let safe_sha: String = sha256
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .take(64)
            .collect();
        self.units_dir.join(format!("{safe_tier}-{safe_sha}.json"))
    }

    fn load_unit_file(&self, tier: &str, sha256: &str, rel_path: &str) -> Option<ExtractedUnit> {
        let path = self.unit_path(tier, sha256);
        let raw = fs::read_to_string(&path).ok()?;
        let val = JsonValue::parse(&raw).ok()?;
        let mut unit = extracted_unit_from_json(&val).ok()?;
        if unit.content_sha256 != sha256 {
            return None;
        }
        let clean_rel = strip_root_token(rel_path);
        if !clean_rel.is_empty() {
            unit.source_file = clean_rel;
        }
        Some(unit)
    }

    /// O(1) stat-index lookup by `(rel_path, tier, mtime_ns, size)` without hashing file bytes.
    pub fn lookup_fast(
        &self,
        rel_path: &str,
        tier: &str,
        mtime_ns: u64,
        size: u64,
    ) -> Option<ExtractedUnit> {
        let norm = normalize_rel_str(rel_path);
        let entry = self.index.get(&index_key(tier, &norm))?;
        if entry.mtime_ns == mtime_ns && entry.size == size {
            self.load_unit_file(tier, &entry.sha256, &norm)
        } else {
            None
        }
    }

    /// Content-addressed fallback lookup when mtime shifted (e.g., fresh clone or branch checkout).
    pub fn lookup_by_content(
        &self,
        rel_path: &str,
        tier: &str,
        content: &[u8],
    ) -> Option<ExtractedUnit> {
        let digest = sha256_hex(content);
        let norm = normalize_rel_str(rel_path);
        self.load_unit_file(tier, &digest, &norm)
    }

    /// Atomically persist an [`ExtractedUnit`] and update the in-memory `stat-index`.
    pub fn put(
        &mut self,
        rel_path: &str,
        mtime_ns: u64,
        size: u64,
        unit: &ExtractedUnit,
    ) -> Result<(), String> {
        let norm = normalize_rel_str(rel_path);
        let tier = if unit.tier.is_empty() {
            "ast".to_string()
        } else {
            unit.tier.clone()
        };
        let sha = if unit.content_sha256.is_empty() {
            sha256_hex(norm.as_bytes())
        } else {
            unit.content_sha256.clone()
        };

        let mut portable_unit = unit.clone();
        portable_unit.source_file = norm.clone();
        portable_unit.content_sha256 = sha.clone();
        portable_unit.tier = tier.clone();

        let unit_json = extracted_unit_to_json(&portable_unit).to_json_string();
        let unit_path = self.unit_path(&tier, &sha);
        atomic_write_bytes(&unit_path, unit_json.as_bytes())?;

        self.index.insert(
            index_key(&tier, &norm),
            StatEntry {
                rel_path: norm,
                mtime_ns,
                size,
                sha256: sha,
                tier,
            },
        );
        Ok(())
    }

    /// Atomically flush `stat-index.json` to disk with deterministic sorted ordering.
    pub fn flush(&self) -> Result<(), String> {
        let entries = JsonValue::Array(
            self.index
                .values()
                .map(|e| {
                    JsonValue::object(vec![
                        ("mtime_ns", JsonValue::Int(e.mtime_ns as i64)),
                        ("rel_path", JsonValue::Str(e.rel_path.clone())),
                        ("sha256", JsonValue::Str(e.sha256.clone())),
                        ("size", JsonValue::Int(e.size as i64)),
                        ("tier", JsonValue::Str(e.tier.clone())),
                    ])
                })
                .collect(),
        );
        let doc = JsonValue::object(vec![
            ("entries", entries),
            ("root_token", JsonValue::Str(ATLAS_ROOT_TOKEN.to_string())),
            ("schema_version", JsonValue::Int(1)),
        ]);
        let idx_path = self.cache_dir.join("stat-index.json");
        atomic_write_bytes(&idx_path, doc.to_json_pretty().as_bytes())
    }
}

/// Serialize an [`ExtractedUnit`] to deterministic JSON.
pub fn extracted_unit_to_json(unit: &ExtractedUnit) -> JsonValue {
    let meta_json = |m: &BTreeMap<String, String>| -> JsonValue {
        JsonValue::Object(
            m.iter()
                .map(|(k, v)| (k.clone(), JsonValue::Str(v.clone())))
                .collect(),
        )
    };
    let nodes = JsonValue::Array(
        unit.nodes
            .iter()
            .map(|n| {
                JsonValue::object(vec![
                    ("canonical_id", JsonValue::Str(n.canonical_id.clone())),
                    ("confidence", JsonValue::Str(n.confidence.as_str().into())),
                    ("kind", JsonValue::Str(n.kind.as_str().into())),
                    ("label", JsonValue::Str(n.label.clone())),
                    ("language", JsonValue::Str(n.language.clone())),
                    ("metadata", meta_json(&n.metadata)),
                    (
                        "rationale",
                        match &n.rationale {
                            Some(r) => JsonValue::Str(r.clone()),
                            None => JsonValue::Null,
                        },
                    ),
                    ("source_file", JsonValue::Str(n.source_file.clone())),
                    ("source_line", JsonValue::Int(n.source_line as i64)),
                ])
            })
            .collect(),
    );
    let edges = JsonValue::Array(
        unit.edges
            .iter()
            .map(|e| {
                JsonValue::object(vec![
                    ("confidence", JsonValue::Str(e.confidence.as_str().into())),
                    (
                        "confidence_score",
                        JsonValue::Float(if e.confidence_score.is_finite() {
                            e.confidence_score
                        } else {
                            e.confidence.default_score()
                        }),
                    ),
                    ("context", JsonValue::Str(e.context.clone())),
                    ("metadata", meta_json(&e.metadata)),
                    ("relation", JsonValue::Str(e.relation.clone())),
                    ("source_file", JsonValue::Str(e.source_file.clone())),
                    ("source_location", JsonValue::Str(e.source_location.clone())),
                    ("src_canonical", JsonValue::Str(e.src_canonical.clone())),
                    ("tgt_canonical", JsonValue::Str(e.tgt_canonical.clone())),
                    (
                        "weight",
                        JsonValue::Float(if e.weight.is_finite() { e.weight } else { 1.0 }),
                    ),
                ])
            })
            .collect(),
    );
    let hyperedges = JsonValue::Array(
        unit.hyperedges
            .iter()
            .map(|h| {
                JsonValue::object(vec![
                    ("confidence", JsonValue::Str(h.confidence.as_str().into())),
                    ("id", JsonValue::Str(h.id.clone())),
                    ("label", JsonValue::Str(h.label.clone())),
                    (
                        "member_canonicals",
                        JsonValue::Array(
                            h.member_canonicals
                                .iter()
                                .map(|s| JsonValue::Str(s.clone()))
                                .collect(),
                        ),
                    ),
                    ("relation", JsonValue::Str(h.relation.clone())),
                ])
            })
            .collect(),
    );
    let unresolved = JsonValue::Array(
        unit.unresolved_calls
            .iter()
            .map(|(a, b, c)| {
                JsonValue::Array(vec![
                    JsonValue::Str(a.clone()),
                    JsonValue::Str(b.clone()),
                    JsonValue::Str(c.clone()),
                ])
            })
            .collect(),
    );

    JsonValue::object(vec![
        (
            "content_sha256",
            JsonValue::Str(unit.content_sha256.clone()),
        ),
        ("edges", edges),
        ("hyperedges", hyperedges),
        ("language", JsonValue::Str(unit.language.clone())),
        ("nodes", nodes),
        ("source_file", JsonValue::Str(unit.source_file.clone())),
        ("tier", JsonValue::Str(unit.tier.clone())),
        ("unresolved_calls", unresolved),
    ])
}

/// Deserialize an [`ExtractedUnit`] from JSON.
pub fn extracted_unit_from_json(val: &JsonValue) -> Result<ExtractedUnit, String> {
    let parse_meta = |v: Option<&JsonValue>| -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        if let Some(entries) = v.and_then(JsonValue::as_object) {
            for (k, val) in entries {
                if let Some(s) = val.as_str() {
                    map.insert(k.clone(), s.to_string());
                }
            }
        }
        map
    };

    let source_file = val
        .get("source_file")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let content_sha256 = val
        .get("content_sha256")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let language = val
        .get("language")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let tier = val
        .get("tier")
        .and_then(JsonValue::as_str)
        .unwrap_or("ast")
        .to_string();

    let mut nodes = Vec::new();
    if let Some(arr) = val.get("nodes").and_then(JsonValue::as_array) {
        for item in arr {
            let canonical_id = item
                .get("canonical_id")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "cached node missing canonical_id".to_string())?
                .to_string();
            let label = item
                .get("label")
                .and_then(JsonValue::as_str)
                .unwrap_or(&canonical_id)
                .to_string();
            let kind = item
                .get("kind")
                .and_then(JsonValue::as_str)
                .map(NodeKind::parse)
                .unwrap_or(NodeKind::Concept);
            let lang = item
                .get("language")
                .and_then(JsonValue::as_str)
                .unwrap_or(&language)
                .to_string();
            let sf = item
                .get("source_file")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let sl = item
                .get("source_line")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as u32;
            let conf = item
                .get("confidence")
                .and_then(JsonValue::as_str)
                .map(Confidence::parse)
                .unwrap_or(Confidence::Inferred);
            let rationale = item
                .get("rationale")
                .and_then(JsonValue::as_str)
                .map(ToString::to_string);
            let metadata = parse_meta(item.get("metadata"));
            nodes.push(RawNode {
                canonical_id,
                label,
                kind,
                language: lang,
                source_file: sf,
                source_line: sl,
                confidence: conf,
                rationale,
                metadata,
            });
        }
    }

    let mut edges = Vec::new();
    if let Some(arr) = val.get("edges").and_then(JsonValue::as_array) {
        for item in arr {
            let src_canonical = item
                .get("src_canonical")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "cached edge missing src_canonical".to_string())?
                .to_string();
            let tgt_canonical = item
                .get("tgt_canonical")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| "cached edge missing tgt_canonical".to_string())?
                .to_string();
            let relation = item
                .get("relation")
                .and_then(JsonValue::as_str)
                .unwrap_or("relates_to")
                .to_string();
            let confidence = item
                .get("confidence")
                .and_then(JsonValue::as_str)
                .map(Confidence::parse)
                .unwrap_or(Confidence::Inferred);
            let confidence_score = item
                .get("confidence_score")
                .and_then(JsonValue::as_f64)
                .unwrap_or_else(|| confidence.default_score());
            let weight = item
                .get("weight")
                .and_then(JsonValue::as_f64)
                .unwrap_or(1.0);
            let context = item
                .get("context")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let sf = item
                .get("source_file")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let sloc = item
                .get("source_location")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let metadata = parse_meta(item.get("metadata"));
            edges.push(RawEdge {
                src_canonical,
                tgt_canonical,
                relation,
                confidence,
                confidence_score,
                weight,
                context,
                source_file: sf,
                source_location: sloc,
                metadata,
            });
        }
    }

    let mut hyperedges = Vec::new();
    if let Some(arr) = val.get("hyperedges").and_then(JsonValue::as_array) {
        for item in arr {
            let id = item
                .get("id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let label = item
                .get("label")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let member_canonicals = item
                .get("member_canonicals")
                .and_then(JsonValue::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let relation = item
                .get("relation")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            let confidence = item
                .get("confidence")
                .and_then(JsonValue::as_str)
                .map(Confidence::parse)
                .unwrap_or(Confidence::Inferred);
            hyperedges.push(RawHyperedge {
                id,
                label,
                member_canonicals,
                relation,
                confidence,
            });
        }
    }

    let mut unresolved_calls = Vec::new();
    if let Some(arr) = val.get("unresolved_calls").and_then(JsonValue::as_array) {
        for item in arr {
            if let Some(triple) = item.as_array() {
                if triple.len() == 3 {
                    if let (Some(a), Some(b), Some(c)) =
                        (triple[0].as_str(), triple[1].as_str(), triple[2].as_str())
                    {
                        unresolved_calls.push((a.to_string(), b.to_string(), c.to_string()));
                    }
                }
            }
        }
    }

    Ok(ExtractedUnit {
        source_file,
        content_sha256,
        language,
        tier,
        nodes,
        edges,
        hyperedges,
        unresolved_calls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::random_hex;

    #[test]
    fn root_path_normalization_is_checkout_portable() {
        let root_a = Path::new("/tmp/checkout-a/myrepo");
        let root_b = Path::new("/var/builds/checkout-b/myrepo");
        let portable = normalize_root_path(root_a, &root_a.join("src/auth/mod.rs"));
        assert_eq!(portable, "$atlas-root$/src/auth/mod.rs");
        assert_eq!(
            denormalize_root_path(root_b, &portable),
            root_b.join("src/auth/mod.rs")
        );
    }

    #[test]
    fn cache_fast_lookup_content_fallback_and_temp_cleanup() {
        let dir = std::env::temp_dir().join(format!("atlas-cache-test-{}", random_hex(6)));
        fs::create_dir_all(dir.join("units")).unwrap();
        // Seed stale crash artifacts
        fs::write(dir.join("stat-index.json.pending"), b"stale").unwrap();
        fs::write(dir.join("units/ast-old.json.tmp"), b"stale").unwrap();

        let mut cache = AtlasCache::open(&dir).unwrap();
        assert!(!dir.join("stat-index.json.pending").exists());
        assert!(!dir.join("units/ast-old.json.tmp").exists());

        let content = b"fn authenticate() {}";
        let digest = sha256_hex(content);
        let unit = ExtractedUnit {
            source_file: "src/auth.rs".to_string(),
            content_sha256: digest.clone(),
            language: "rust".to_string(),
            tier: "ast".to_string(),
            nodes: vec![RawNode {
                canonical_id: "src/auth.rs::authenticate".to_string(),
                label: "authenticate".to_string(),
                kind: NodeKind::Function,
                language: "rust".to_string(),
                source_file: "src/auth.rs".to_string(),
                source_line: 1,
                confidence: Confidence::Extracted,
                rationale: None,
                metadata: BTreeMap::new(),
            }],
            edges: Vec::new(),
            hyperedges: Vec::new(),
            unresolved_calls: Vec::new(),
        };

        cache
            .put("src/auth.rs", 123_456, content.len() as u64, &unit)
            .unwrap();
        cache.flush().unwrap();

        // Reload fresh cache from disk
        let reloaded = AtlasCache::open(&dir).unwrap();
        assert_eq!(reloaded.entry_count(), 1);
        let fast = reloaded
            .lookup_fast("src/auth.rs", "ast", 123_456, content.len() as u64)
            .expect("fast hit");
        assert_eq!(fast.nodes.len(), 1);
        assert_eq!(fast.source_file, "src/auth.rs");

        // Mtime changed -> fast miss, content hit!
        assert!(reloaded
            .lookup_fast("src/auth.rs", "ast", 999_999, content.len() as u64)
            .is_none());
        let by_content = reloaded
            .lookup_by_content("src/auth.rs", "ast", content)
            .expect("content hit");
        assert_eq!(by_content.content_sha256, digest);

        // Separate tier doesn't collide
        assert!(reloaded
            .lookup_fast("src/auth.rs", "semantic", 123_456, content.len() as u64)
            .is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}

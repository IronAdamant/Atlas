//! In-memory warm graph and search index cache keyed strictly by
//! `(snapshot_path, mtime, len)`.
//!
//! Avoids re-parsing `atlas.bin` / `graph.json` and recomputing searchable node blobs,
//! identifier token lists, and character trigrams across repeated MCP and warm queries
//! while invalidating immediately whenever a snapshot's path, modification timestamp,
//! or byte length changes.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use crate::hooks::{load_existing_graph, resolve_atlas_dir, ATLAS_BIN_NAME, ATLAS_JSON_NAME};
use crate::types::{AtlasGraph, AtlasNode};

/// Cache validation key tying a loaded graph strictly to its on-disk snapshot identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotKey {
    pub path: PathBuf,
    pub mtime: Option<SystemTime>,
    pub len: u64,
}

impl SnapshotKey {
    /// Inspects `atlas_dir` (`atlas.bin` preferred, fallback `graph.json`) and returns
    /// its `(path, mtime, len)` fingerprint if an artifact exists on disk.
    pub fn probe(atlas_dir: &Path) -> Option<Self> {
        for name in [ATLAS_BIN_NAME, ATLAS_JSON_NAME] {
            let p = atlas_dir.join(name);
            if let Ok(meta) = fs::metadata(&p) {
                return Some(Self {
                    path: p,
                    mtime: meta.modified().ok(),
                    len: meta.len(),
                });
            }
        }
        None
    }
}

/// Precomputed per-graph search acceleration structures built once when a snapshot loads.
///
/// Eliminates per-query lowercasing, CamelCase/snake_case splitting, and `BTreeSet` trigram
/// allocations so repeated warm queries stay well under 200 ms on large Rust workspaces.
#[derive(Debug)]
pub struct WarmSearchIndex {
    pub blobs: Vec<String>,
    pub labels_lower: Vec<String>,
    pub canonicals_lower: Vec<String>,
    pub ident_tokens: Vec<Vec<String>>,
    pub label_trigrams: Vec<Vec<[char; 3]>>,
    /// Inverted index from lowercased identifier sub-token -> sorted node IDs.
    pub token_postings: HashMap<String, Vec<u32>>,
    /// Inverted index from label 3-char trigram -> sorted node IDs.
    pub trigram_postings: HashMap<[char; 3], Vec<u32>>,
}

impl WarmSearchIndex {
    /// Builds a [`WarmSearchIndex`] in a single linear pass over `graph.nodes`.
    pub fn build(graph: &AtlasGraph) -> Self {
        let n = graph.nodes.len();
        let mut blobs = Vec::with_capacity(n);
        let mut labels_lower = Vec::with_capacity(n);
        let mut canonicals_lower = Vec::with_capacity(n);
        let mut ident_tokens = Vec::with_capacity(n);
        let mut label_trigrams = Vec::with_capacity(n);
        let mut token_postings: HashMap<String, Vec<u32>> = HashMap::new();
        let mut trigram_postings: HashMap<[char; 3], Vec<u32>> = HashMap::new();

        for (i, node) in graph.nodes.iter().enumerate() {
            let nid = i as u32;
            let lbl_lower = node.label.to_ascii_lowercase();
            let cid_lower = node.canonical_id.to_ascii_lowercase();
            let blob = build_searchable_blob(node, &lbl_lower, &cid_lower);

            let mut toks = split_camel_snake_tokens(&node.label);
            toks.extend(split_camel_snake_tokens(&node.source_file));
            toks.sort();
            toks.dedup();
            for tok in &toks {
                token_postings.entry(tok.clone()).or_default().push(nid);
            }

            let tris = sorted_char_trigrams(&lbl_lower);
            for &tri in &tris {
                trigram_postings.entry(tri).or_default().push(nid);
            }

            blobs.push(blob);
            labels_lower.push(lbl_lower);
            canonicals_lower.push(cid_lower);
            ident_tokens.push(toks);
            label_trigrams.push(tris);
        }

        Self {
            blobs,
            labels_lower,
            canonicals_lower,
            ident_tokens,
            label_trigrams,
            token_postings,
            trigram_postings,
        }
    }
}

/// Cached `(graph, search_index)` pair paired with its validating [`SnapshotKey`].
#[derive(Debug)]
pub struct CachedSnapshot {
    pub key: Option<SnapshotKey>,
    pub graph: Arc<AtlasGraph>,
    pub search_index: Arc<WarmSearchIndex>,
}

struct CachedEntry {
    root: PathBuf,
    atlas_dir: PathBuf,
    preloaded: bool,
    snapshot: Arc<CachedSnapshot>,
}

/// Multi-project LRU cache keyed by `(root, atlas_dir)` and strictly validated by
/// `(snapshot_path, mtime, len)`.
pub struct WarmGraphCache {
    capacity: usize,
    entries: VecDeque<CachedEntry>,
    hits: u64,
    misses: u64,
}

impl WarmGraphCache {
    /// Creates a new LRU cache holding up to `capacity` (minimum 1) parsed snapshots.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: VecDeque::with_capacity(capacity.max(1)),
            hits: 0,
            misses: 0,
        }
    }

    /// Returns `(hits, misses)` counters for warm-cache observability and testing.
    pub fn stats(&self) -> (u64, u64) {
        (self.hits, self.misses)
    }

    /// Returns the number of cached projects currently resident in memory.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when the cache holds zero snapshots.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes any cached snapshot for `canonical_root` (used after an inline/background rebuild).
    pub fn invalidate(&mut self, canonical_root: &Path) {
        let atlas_dir = resolve_atlas_dir(canonical_root);
        self.entries
            .retain(|e| !(e.root == canonical_root && e.atlas_dir == atlas_dir));
    }

    /// Returns the cached [`CachedSnapshot`] when `(path, mtime, len)` matches on disk;
    /// otherwise parses `atlas.bin` / `graph.json`, builds its [`WarmSearchIndex`], and caches it.
    pub fn get_or_load(&mut self, canonical_root: &Path) -> Result<Arc<CachedSnapshot>, String> {
        let atlas_dir = resolve_atlas_dir(canonical_root);
        let cur_key = SnapshotKey::probe(&atlas_dir);

        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.root == canonical_root && e.atlas_dir == atlas_dir)
        {
            let valid = match (&self.entries[pos].snapshot.key, &cur_key) {
                (Some(cached), Some(now)) => cached == now,
                (None, None) => self.entries[pos].preloaded,
                _ => false,
            };
            if valid {
                self.hits += 1;
                let entry = self.entries.remove(pos).unwrap();
                let arc = Arc::clone(&entry.snapshot);
                self.entries.push_back(entry);
                return Ok(arc);
            }
            self.entries.remove(pos);
        }

        self.misses += 1;
        let loaded = load_existing_graph(&atlas_dir)?;
        let search_index = Arc::new(WarmSearchIndex::build(&loaded));
        let snapshot = Arc::new(CachedSnapshot {
            key: cur_key,
            graph: Arc::new(loaded),
            search_index,
        });
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(CachedEntry {
            root: canonical_root.to_path_buf(),
            atlas_dir,
            preloaded: false,
            snapshot: Arc::clone(&snapshot),
        });
        Ok(snapshot)
    }

    /// Inserts an in-memory preloaded graph (used by tests and embedded callers).
    pub fn insert_preloaded(&mut self, canonical_root: PathBuf, graph: AtlasGraph) {
        let atlas_dir = resolve_atlas_dir(&canonical_root);
        self.entries
            .retain(|e| !(e.root == canonical_root && e.atlas_dir == atlas_dir));
        if self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        let key = SnapshotKey::probe(&atlas_dir);
        let search_index = Arc::new(WarmSearchIndex::build(&graph));
        self.entries.push_back(CachedEntry {
            root: canonical_root,
            atlas_dir,
            preloaded: true,
            snapshot: Arc::new(CachedSnapshot {
                key,
                graph: Arc::new(graph),
                search_index,
            }),
        });
    }
}

fn build_searchable_blob(node: &AtlasNode, lbl_lower: &str, cid_lower: &str) -> String {
    let mut s = format!(
        "{} {} {}",
        lbl_lower,
        cid_lower,
        node.source_file.to_ascii_lowercase()
    );
    if let Some(ref rat) = node.rationale {
        s.push(' ');
        s.push_str(&rat.to_ascii_lowercase());
    }
    s
}

/// Splits CamelCase and snake_case identifiers into lowercased tokens.
pub(crate) fn split_camel_snake_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;

    for ch in s.chars() {
        if !ch.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            prev_lower = false;
            continue;
        }
        if ch.is_uppercase() && prev_lower && !cur.is_empty() {
            out.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(ch);
        prev_lower = ch.is_lowercase();
    }
    if !cur.is_empty() {
        out.push(cur.to_ascii_lowercase());
    }
    out
}

/// Extracts sorted, deduplicated 3-character trigrams for fast merge-join Jaccard scoring.
pub(crate) fn sorted_char_trigrams(s: &str) -> Vec<[char; 3]> {
    let chars: Vec<char> = s.to_ascii_lowercase().chars().collect();
    if chars.len() < 3 {
        return Vec::new();
    }
    let mut out: Vec<[char; 3]> = chars.windows(3).map(|w| [w[0], w[1], w[2]]).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Computes exact Jaccard similarity between two sorted, deduplicated trigram slices in `O(|a|+|b|)`.
pub(crate) fn sorted_trigram_jaccard(a: &[[char; 3]], b: &[[char; 3]]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let (mut i, mut j, mut inter) = (0usize, 0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::save_atlas_bin;
    use crate::types::{Confidence, NodeKind};
    use crate::velum::crypto::id_hex;
    use std::collections::BTreeMap;

    #[test]
    fn cache_hits_on_unchanged_snapshot_and_invalidates_on_len_change() {
        let base = std::env::temp_dir().join(format!("atlas-wcache-{}", id_hex(6)));
        let atlas_dir = base.join(".atlas");
        fs::create_dir_all(&atlas_dir).unwrap();

        let mut g1 = AtlasGraph::new("cache-demo");
        g1.nodes.push(AtlasNode {
            id: 0,
            canonical_id: "rust::src/a.rs::alpha".into(),
            label: "alpha".into(),
            kind: NodeKind::Function,
            language: "rust".into(),
            source_file: "src/a.rs".into(),
            source_line: 1,
            repo: "cache-demo".into(),
            community: Some(0),
            centrality: 0.1,
            is_god_node: false,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        });
        g1.rebuild_csr();
        save_atlas_bin(&g1, &atlas_dir.join(ATLAS_BIN_NAME)).unwrap();

        let mut cache = WarmGraphCache::new(4);
        let s1 = cache.get_or_load(&base).expect("load 1");
        let s2 = cache.get_or_load(&base).expect("load 2");
        assert!(Arc::ptr_eq(&s1, &s2), "unchanged snapshot must reuse Arc");
        assert_eq!(cache.stats(), (1, 1));

        // Rewrite with extra node (different byte length even if mtime is identical!).
        let mut g2 = g1.clone();
        g2.nodes.push(AtlasNode {
            id: 1,
            canonical_id: "rust::src/b.rs::beta_extra_symbol".into(),
            label: "beta_extra_symbol".into(),
            kind: NodeKind::Function,
            language: "rust".into(),
            source_file: "src/b.rs".into(),
            source_line: 2,
            repo: "cache-demo".into(),
            community: Some(0),
            centrality: 0.2,
            is_god_node: false,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        });
        g2.rebuild_csr();
        save_atlas_bin(&g2, &atlas_dir.join(ATLAS_BIN_NAME)).unwrap();

        let s3 = cache.get_or_load(&base).expect("load 3");
        assert!(!Arc::ptr_eq(&s1, &s3), "len change must invalidate cache");
        assert_eq!(s3.graph.node_count(), 2);
        assert_eq!(cache.stats(), (1, 2));

        let _ = fs::remove_dir_all(&base);
    }
}

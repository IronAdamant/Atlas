//! 3-Tier Entity Deduplication with ALL 6 Fail-Closed False-Merge Guards.
//!
//! Stages:
//! - Stage 0: Exact-ID total-order collision resolution (`Extracted > Inferred > Ambiguous`, code > concept, lexical)
//! - Pass 1: NFKC + fixpoint casefold exact label match with Shannon entropy `>= 2.5` guard
//! - Pass 2: Pure-`std` 128-perm Mersenne-prime MinHash/LSH + Jaro/Jaro-Winkler + Damerau-Levenshtein
//!   + `+5.0` same-Leiden-community boost
//! - Pass 3: Optional `--dedup-llm` tie-breaker callback for borderline candidates (still strictly bound by all 6 guards)
//!
//! All 6 Fail-Closed False-Merge Guards (refuse merge if ANY triggers):
//! 1. `distinct_file_homonym`
//! 2. `incompatible_node_kind`
//! 3. `cross_language_homonym`
//! 4. `low_entropy_or_short`
//! 5. `version_or_numeric_suffix`
//! 6. `antonym_polarity`

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::types::{AtlasEdge, AtlasGraph, AtlasNode, Hyperedge, NodeKind};
use crate::velum::json::JsonValue;
use crate::velum::unicode::{casefold_fixpoint, nfkc_normalize, shannon_entropy, strip_invisible};

const MERSENNE_P: u64 = (1u64 << 61) - 1;
const MINHASH_PERMS: usize = 128;
const LSH_BANDS: usize = 32;
const LSH_ROWS: usize = 4;
/// Maximum number of individual guard-block records retained in [`DedupReport::blocked_by_guards`].
/// Exact counts per guard are always recorded in [`DedupReport::guard_block_counts`].
pub const MAX_BLOCKED_SAMPLE: usize = 64;
const PASS1_EXACT_BUCKET_LIMIT: usize = 16;
const PASS1_FILE_GROUP_CAP: usize = 32;
const PASS1_NEIGHBOR_POSTING_CAP: usize = 64;

/// A single completed deduplication merge.
#[derive(Debug, Clone, PartialEq)]
pub struct DedupMerge {
    pub kept_canonical: String,
    pub merged_canonical: String,
    pub stage: String,
    pub score: f64,
}

/// A candidate merge rejected fail-closed by one of the 6 safety guards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DedupBlocked {
    pub left_canonical: String,
    pub right_canonical: String,
    pub guard: String,
    pub reason: String,
}

/// Structured audit report returned by [`deduplicate_graph`].
#[derive(Debug, Clone, Default)]
pub struct DedupReport {
    pub nodes_before: usize,
    pub nodes_after: usize,
    pub merged_count: usize,
    pub merges: Vec<DedupMerge>,
    pub blocked_by_guards: Vec<DedupBlocked>,
    pub guard_block_counts: BTreeMap<String, usize>,
}

impl DedupReport {
    /// Exact count of all candidate pairs blocked by merge guards across every guard kind.
    pub fn total_blocked(&self) -> usize {
        self.guard_block_counts.values().sum()
    }

    pub fn to_json(&self) -> JsonValue {
        let merges = JsonValue::Array(
            self.merges
                .iter()
                .map(|m| {
                    JsonValue::object(vec![
                        ("kept_canonical", JsonValue::Str(m.kept_canonical.clone())),
                        (
                            "merged_canonical",
                            JsonValue::Str(m.merged_canonical.clone()),
                        ),
                        ("score", JsonValue::Float(m.score)),
                        ("stage", JsonValue::Str(m.stage.clone())),
                    ])
                })
                .collect(),
        );
        let guard_counts = JsonValue::Object(
            self.guard_block_counts
                .iter()
                .map(|(k, &v)| (k.clone(), JsonValue::Int(v as i64)))
                .collect(),
        );
        JsonValue::object(vec![
            ("guard_block_counts", guard_counts),
            ("merged_count", JsonValue::Int(self.merged_count as i64)),
            ("merges", merges),
            ("nodes_after", JsonValue::Int(self.nodes_after as i64)),
            ("nodes_before", JsonValue::Int(self.nodes_before as i64)),
        ])
    }
}

fn normalize_label(raw: &str) -> String {
    let stripped = strip_invisible(raw);
    let nfkc = nfkc_normalize(&stripped);
    let folded = casefold_fixpoint(&nfkc);
    strip_invisible(&folded)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_generic_stop_name(norm: &str) -> bool {
    matches!(
        norm,
        "init"
            | "main"
            | "run"
            | "data"
            | "info"
            | "item"
            | "items"
            | "node"
            | "edge"
            | "util"
            | "utils"
            | "helper"
            | "helpers"
            | "common"
            | "base"
            | "core"
            | "config"
            | "opts"
            | "options"
            | "args"
            | "params"
            | "ctx"
            | "context"
            | "state"
            | "error"
            | "err"
            | "result"
            | "res"
            | "req"
            | "resp"
            | "value"
            | "val"
            | "key"
            | "keys"
            | "list"
            | "map"
            | "set"
            | "get"
            | "put"
            | "add"
            | "del"
            | "new"
            | "build"
            | "make"
            | "create"
            | "update"
            | "delete"
            | "test"
            | "tests"
            | "mock"
            | "stub"
            | "impl"
            | "type"
            | "kind"
            | "name"
            | "id"
            | "ids"
            | "index"
            | "temp"
            | "tmp"
            | "foo"
            | "bar"
            | "baz"
            | "handler"
            | "service"
            | "manager"
            | "client"
            | "server"
            | "model"
            | "models"
            | "view"
            | "controller"
            | "module"
            | "file"
            | "default"
            | "self"
            | "this"
            | "super"
    )
}

fn split_ident_tokens(label: &str) -> Vec<String> {
    let norm_raw = nfkc_normalize(&strip_invisible(label));
    let chars: Vec<char> = norm_raw.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    let mut prev_upper = false;
    let mut prev_digit = false;

    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(casefold_fixpoint(&cur));
                cur.clear();
            }
            prev_lower = false;
            prev_upper = false;
            prev_digit = false;
            continue;
        }
        let is_digit = ch.is_ascii_digit();
        let is_upper = ch.is_uppercase();
        let next_is_lower = chars
            .get(idx + 1)
            .map(|c| c.is_lowercase())
            .unwrap_or(false);
        let acronym_boundary = is_upper && prev_upper && next_is_lower;
        if ((is_upper && prev_lower) || acronym_boundary || (is_digit != prev_digit))
            && !cur.is_empty()
        {
            out.push(casefold_fixpoint(&cur));
            cur.clear();
        }
        cur.push(ch);
        prev_lower = ch.is_lowercase();
        prev_upper = is_upper;
        prev_digit = is_digit;
    }
    if !cur.is_empty() {
        out.push(casefold_fixpoint(&cur));
    }
    out
}

fn extract_numeric_runs(s: &str) -> Vec<String> {
    let mut runs = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            runs.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        runs.push(cur);
    }
    runs
}

const ANTONYM_PAIRS: &[(&str, &str)] = &[
    ("encode", "decode"),
    ("encoder", "decoder"),
    ("read", "write"),
    ("reader", "writer"),
    ("start", "stop"),
    ("enable", "disable"),
    ("enabled", "disabled"),
    ("allow", "deny"),
    ("allowed", "denied"),
    ("min", "max"),
    ("tx", "rx"),
    ("in", "out"),
    ("inbound", "outbound"),
    ("ingress", "egress"),
    ("input", "output"),
    ("encrypt", "decrypt"),
    ("serialize", "deserialize"),
    ("compress", "decompress"),
    ("marshal", "unmarshal"),
    ("pack", "unpack"),
    ("parse", "format"),
    ("load", "save"),
    ("open", "close"),
    ("lock", "unlock"),
    ("push", "pop"),
    ("get", "set"),
    ("send", "recv"),
    ("sender", "receiver"),
    ("import", "export"),
    ("add", "remove"),
    ("create", "delete"),
    ("insert", "delete"),
    ("begin", "end"),
    ("before", "after"),
    ("pre", "post"),
    ("asc", "desc"),
    ("left", "right"),
    ("up", "down"),
    ("src", "dst"),
    ("source", "target"),
    ("client", "server"),
    ("public", "private"),
    ("sync", "async"),
    ("true", "false"),
    ("on", "off"),
    ("yes", "no"),
    ("valid", "invalid"),
    ("mount", "unmount"),
    ("attach", "detach"),
    ("bind", "unbind"),
    ("connect", "disconnect"),
    ("login", "logout"),
    ("sign", "verify"),
    ("inc", "dec"),
    ("increment", "decrement"),
    ("producer", "consumer"),
    ("upstream", "downstream"),
    ("positive", "negative"),
    ("include", "exclude"),
    ("accept", "reject"),
    ("grant", "revoke"),
    ("acquire", "release"),
    ("alloc", "free"),
    ("subscribe", "unsubscribe"),
    ("register", "unregister"),
    ("enter", "exit"),
    ("request", "response"),
    ("req", "resp"),
    ("first", "last"),
    ("head", "tail"),
    ("parent", "child"),
    ("install", "uninstall"),
    ("normalize", "denormalize"),
    ("norm", "denorm"),
    ("load", "unload"),
    ("wrap", "unwrap"),
    ("escape", "unescape"),
    ("quote", "unquote"),
    ("link", "unlink"),
    ("do", "undo"),
    ("set", "unset"),
    ("check", "uncheck"),
    ("fold", "unfold"),
    ("box", "unbox"),
    ("zip", "unzip"),
    ("signed", "unsigned"),
];

fn normalize_lang(lang: &str) -> String {
    match lang.trim().to_ascii_lowercase().as_str() {
        "ts" | "tsx" | "typescript" => "typescript".to_string(),
        "js" | "jsx" | "javascript" => "javascript".to_string(),
        "py" | "python" => "python".to_string(),
        "rs" | "rust" => "rust".to_string(),
        "c++" | "cpp" | "cc" | "cxx" => "cpp".to_string(),
        "cs" | "csharp" | "c#" => "csharp".to_string(),
        "sh" | "bash" | "shell" => "bash".to_string(),
        "cbl" | "cob" | "cobol" => "cobol".to_string(),
        "tf" | "hcl" | "terraform" => "terraform".to_string(),
        "md" | "markdown" => "markdown".to_string(),
        other => other.to_string(),
    }
}

fn is_concrete_language(lang: &str) -> bool {
    !matches!(lang, "" | "unknown" | "external" | "concept" | "mixed")
}

fn kinds_compatible(a: &NodeKind, b: &NodeKind) -> bool {
    if a == b {
        return true;
    }
    matches!(
        (a, b),
        (NodeKind::Class, NodeKind::Struct)
            | (NodeKind::Struct, NodeKind::Class)
            | (NodeKind::Trait, NodeKind::Interface)
            | (NodeKind::Interface, NodeKind::Trait)
            | (NodeKind::Function, NodeKind::Method)
            | (NodeKind::Method, NodeKind::Function)
            | (NodeKind::Rationale, NodeKind::Adr)
            | (NodeKind::Adr, NodeKind::Rationale)
            | (NodeKind::Concept, NodeKind::External)
            | (NodeKind::External, NodeKind::Concept)
    )
}

fn has_explicit_bridge(graph: &AtlasGraph, a: u32, b: u32) -> bool {
    for &eid in graph
        .out_edge_ids(a)
        .iter()
        .chain(graph.in_edge_ids(a).iter())
    {
        if let Some(edge) = graph.edges.get(eid as usize) {
            let matches_pair = (edge.src == a && edge.tgt == b) || (edge.src == b && edge.tgt == a);
            if matches_pair
                && matches!(
                    edge.relation.as_str(),
                    "same_type_as" | "scip_impl" | "cites" | "alias_of"
                )
            {
                return true;
            }
        }
    }
    false
}

fn neighbor_set(graph: &AtlasGraph, u: u32) -> BTreeSet<u32> {
    let mut set = BTreeSet::new();
    for &eid in graph.out_edge_ids(u) {
        if let Some(e) = graph.edges.get(eid as usize) {
            if e.tgt != u {
                set.insert(e.tgt);
            }
        }
    }
    for &eid in graph.in_edge_ids(u) {
        if let Some(e) = graph.edges.get(eid as usize) {
            if e.src != u {
                set.insert(e.src);
            }
        }
    }
    set
}

/// Evaluate ALL 6 Fail-Closed False-Merge Guards for node pair `(a, b)`.
///
/// Returns `Ok(())` ONLY when every single guard passes; returns `Err((guard_name, reason))`
/// immediately if ANY guard triggers.
pub fn check_merge_guards(
    graph: &AtlasGraph,
    a: u32,
    b: u32,
) -> Result<(), (&'static str, String)> {
    let Some(na) = graph.nodes.get(a as usize) else {
        return Err(("invalid_node", "left node index out of range".to_string()));
    };
    let Some(nb) = graph.nodes.get(b as usize) else {
        return Err(("invalid_node", "right node index out of range".to_string()));
    };

    // Guard 2: Incompatible NodeKind guard
    if !kinds_compatible(&na.kind, &nb.kind) {
        return Err((
            "incompatible_node_kind",
            format!(
                "refusing merge of incompatible kinds '{}' vs '{}'",
                na.kind.as_str(),
                nb.kind.as_str()
            ),
        ));
    }

    // Guard 3: Cross-language homonym guard
    let la = normalize_lang(&na.language);
    let lb = normalize_lang(&nb.language);
    if is_concrete_language(&la)
        && is_concrete_language(&lb)
        && la != lb
        && !has_explicit_bridge(graph, a, b)
    {
        return Err((
            "cross_language_homonym",
            format!("refusing cross-language merge ('{la}' vs '{lb}') without explicit bridge"),
        ));
    }

    // Guard 4: Low-entropy / short-label guard
    let norm_a = normalize_label(&na.label);
    let norm_b = normalize_label(&nb.label);
    let ent_a = shannon_entropy(&norm_a);
    let ent_b = shannon_entropy(&norm_b);
    if norm_a.chars().count() < 4
        || norm_b.chars().count() < 4
        || ent_a < 2.5
        || ent_b < 2.5
        || is_generic_stop_name(&norm_a)
        || is_generic_stop_name(&norm_b)
    {
        return Err((
            "low_entropy_or_short",
            format!(
                "refusing low-entropy/short/generic label merge ('{}' H={:.2}, '{}' H={:.2})",
                na.label, ent_a, nb.label, ent_b
            ),
        ));
    }

    // Guard 5: Version / numeric suffix guard
    let nums_a = extract_numeric_runs(&norm_a);
    let nums_b = extract_numeric_runs(&norm_b);
    if nums_a != nums_b {
        return Err((
            "version_or_numeric_suffix",
            format!(
                "refusing merge with differing version/numeric tokens ({nums_a:?} vs {nums_b:?})"
            ),
        ));
    }

    // Guard 6: Antonym / polarity guard
    let toks_a: BTreeSet<String> = split_ident_tokens(&na.label).into_iter().collect();
    let toks_b: BTreeSet<String> = split_ident_tokens(&nb.label).into_iter().collect();
    for &(left, right) in ANTONYM_PAIRS {
        let a_has_l = toks_a.contains(left);
        let a_has_r = toks_a.contains(right);
        let b_has_l = toks_b.contains(left);
        let b_has_r = toks_b.contains(right);
        if (a_has_l && !a_has_r && b_has_r && !b_has_l)
            || (a_has_r && !a_has_l && b_has_l && !b_has_r)
        {
            return Err((
                "antonym_polarity",
                format!(
                    "refusing antonym/polarity merge ('{}' vs '{}': {left}/{right})",
                    na.label, nb.label
                ),
            ));
        }
    }

    // Guard 1: Distinct file/module homonym guard
    if !na.source_file.is_empty()
        && !nb.source_file.is_empty()
        && na.source_file != nb.source_file
        && !has_explicit_bridge(graph, a, b)
    {
        let nbrs_a = neighbor_set(graph, a);
        let nbrs_b = neighbor_set(graph, b);
        let common = nbrs_a.intersection(&nbrs_b).count();
        let union = nbrs_a.len() + nbrs_b.len() - common;
        let overlap = if union == 0 {
            0.0
        } else {
            common as f64 / union as f64
        };
        if common == 0 || overlap < 0.25 {
            return Err((
                "distinct_file_homonym",
                format!(
                    "refusing distinct-file homonym merge ('{}' vs '{}', neighborhood overlap={:.2})",
                    na.source_file, nb.source_file, overlap
                ),
            ));
        }
    }

    // Guard 7: Distinct owner / container guard (e.g. `Sha256::compress` vs `Sha1::compress`,
    // `RefreshOutcome::to_json` vs `BuildSummary::to_json`, `Trait::m` vs `Struct::m`).
    let owner_a = na
        .metadata
        .get("owner")
        .or_else(|| na.metadata.get("impl_for"))
        .map(String::as_str);
    let owner_b = nb
        .metadata
        .get("owner")
        .or_else(|| nb.metadata.get("impl_for"))
        .map(String::as_str);
    if owner_a != owner_b && !has_explicit_bridge(graph, a, b) {
        return Err((
            "distinct_owner",
            format!(
                "refusing merge across distinct owners ({:?} vs {:?})",
                owner_a.unwrap_or("<free>"),
                owner_b.unwrap_or("<free>")
            ),
        ));
    }

    let both_callable = matches!(na.kind, NodeKind::Function | NodeKind::Method)
        && matches!(nb.kind, NodeKind::Function | NodeKind::Method);

    // Guard 8: Functions/methods with different normalized names are never merged
    // (e.g. `install_hooks` vs `uninstall_hooks`, `is_left_boundary_no_dash` vs `is_left_boundary_no_dot`).
    if both_callable && norm_a != norm_b && !has_explicit_bridge(graph, a, b) {
        return Err((
            "distinct_function_name",
            format!(
                "refusing merge of functions with distinct names ('{}' vs '{}')",
                na.label, nb.label
            ),
        ));
    }

    // Guard 9: Distinct function bodies (when body hashes are recorded and differ).
    if let (Some(ha), Some(hb)) = (na.metadata.get("body_hash"), nb.metadata.get("body_hash")) {
        if ha != hb {
            return Err((
                "distinct_function_body",
                format!(
                    "refusing merge of functions with distinct bodies ('{}' vs '{}')",
                    na.label, nb.label
                ),
            ));
        }
    }

    // Guard 10: Distinct concrete definitions in the same file (different definition lines).
    let both_code_defs = matches!(
        na.kind,
        NodeKind::Function
            | NodeKind::Method
            | NodeKind::Struct
            | NodeKind::Class
            | NodeKind::Trait
            | NodeKind::Interface
    ) && matches!(
        nb.kind,
        NodeKind::Function
            | NodeKind::Method
            | NodeKind::Struct
            | NodeKind::Class
            | NodeKind::Trait
            | NodeKind::Interface
    );
    if both_code_defs
        && !na.source_file.is_empty()
        && na.source_file == nb.source_file
        && na.source_line > 0
        && nb.source_line > 0
        && na.source_line != nb.source_line
        && !has_explicit_bridge(graph, a, b)
    {
        return Err((
            "distinct_definition_site",
            format!(
                "refusing merge of distinct definitions in '{}' (line {} vs line {})",
                na.source_file, na.source_line, nb.source_line
            ),
        ));
    }

    // Guard 11: Functions/methods in distinct files are never merged without an explicit bridge
    // even when they happen to share a common helper neighbor (e.g. `to_json` across structs).
    if both_callable
        && !na.source_file.is_empty()
        && !nb.source_file.is_empty()
        && na.source_file != nb.source_file
        && !has_explicit_bridge(graph, a, b)
    {
        return Err((
            "distinct_file_function",
            format!(
                "refusing cross-file function merge ('{}' in '{}' vs '{}' in '{}')",
                na.label, na.source_file, nb.label, nb.source_file
            ),
        ));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Pure-std String Similarities & 128-perm Mersenne-Prime MinHash/LSH
// ---------------------------------------------------------------------------

/// Compute Jaro-Winkler similarity in `[0.0, 1.0]`.
pub fn jaro_winkler(a: &str, b: &str) -> f64 {
    let ca: Vec<char> = a.chars().collect();
    let cb: Vec<char> = b.chars().collect();
    if ca.is_empty() && cb.is_empty() {
        return 1.0;
    }
    if ca.is_empty() || cb.is_empty() {
        return 0.0;
    }
    if ca == cb {
        return 1.0;
    }

    let match_dist = (ca.len().max(cb.len()) / 2).saturating_sub(1);
    let mut a_matched = vec![false; ca.len()];
    let mut b_matched = vec![false; cb.len()];
    let mut matches = 0usize;

    for (i, &ch_a) in ca.iter().enumerate() {
        let start = i.saturating_sub(match_dist);
        let end = (i + match_dist + 1).min(cb.len());
        for j in start..end {
            if !b_matched[j] && cb[j] == ch_a {
                a_matched[i] = true;
                b_matched[j] = true;
                matches += 1;
                break;
            }
        }
    }
    if matches == 0 {
        return 0.0;
    }

    let mut transpositions = 0usize;
    let mut k = 0usize;
    for i in 0..ca.len() {
        if !a_matched[i] {
            continue;
        }
        while !b_matched[k] {
            k += 1;
        }
        if ca[i] != cb[k] {
            transpositions += 1;
        }
        k += 1;
    }

    let m = matches as f64;
    let jaro =
        (m / ca.len() as f64 + m / cb.len() as f64 + (m - (transpositions as f64) / 2.0) / m) / 3.0;

    let prefix = ca
        .iter()
        .zip(cb.iter())
        .take(4)
        .take_while(|(x, y)| x == y)
        .count();
    (jaro + (prefix as f64) * 0.1 * (1.0 - jaro)).min(1.0)
}

/// Compute Optimal String Alignment / Damerau-Levenshtein edit distance.
pub fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let ca: Vec<char> = a.chars().collect();
    let cb: Vec<char> = b.chars().collect();
    let la = ca.len();
    let lb = cb.len();
    if la == 0 {
        return lb;
    }
    if lb == 0 {
        return la;
    }

    let mut d = vec![vec![0usize; lb + 1]; la + 1];
    for (i, row) in d.iter_mut().enumerate().take(la + 1) {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate().take(lb + 1) {
        *cell = j;
    }

    for i in 1..=la {
        for j in 1..=lb {
            let cost = usize::from(ca[i - 1] != cb[j - 1]);
            let mut best = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && ca[i - 1] == cb[j - 2] && ca[i - 2] == cb[j - 1] {
                best = best.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = best;
        }
    }
    d[la][lb]
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h % MERSENNE_P
}

fn build_minhash_params() -> [(u64, u64); MINHASH_PERMS] {
    let mut seed: u64 = 0x4154_4c41_535f_4445; // "ATLAS_DE"
    let mut params = [(1u64, 0u64); MINHASH_PERMS];
    for slot in &mut params {
        let a = (splitmix64(&mut seed) % (MERSENNE_P - 1)) + 1;
        let b = splitmix64(&mut seed) % MERSENNE_P;
        *slot = (a, b);
    }
    params
}

fn shingle_hashes(norm: &str) -> Vec<u64> {
    let chars: Vec<char> = norm.chars().collect();
    let mut set: BTreeSet<u64> = BTreeSet::new();
    if chars.len() >= 3 {
        for win in chars.windows(3) {
            let s: String = win.iter().collect();
            set.insert(fnv1a_64(s.as_bytes()));
        }
    } else if !chars.is_empty() {
        set.insert(fnv1a_64(norm.as_bytes()));
    }
    for tok in split_ident_tokens(norm) {
        if tok.len() >= 2 {
            set.insert(fnv1a_64(tok.as_bytes()));
        }
    }
    set.into_iter().collect()
}

fn compute_minhash_signature(
    shingles: &[u64],
    params: &[(u64, u64); MINHASH_PERMS],
) -> [u64; MINHASH_PERMS] {
    let mut sig = [MERSENNE_P; MINHASH_PERMS];
    for &sh in shingles {
        let x = u128::from(sh);
        let p = u128::from(MERSENNE_P);
        for (i, &(a, b)) in params.iter().enumerate() {
            let h = ((u128::from(a) * x + u128::from(b)) % p) as u64;
            if h < sig[i] {
                sig[i] = h;
            }
        }
    }
    sig
}

fn minhash_similarity(a: &[u64; MINHASH_PERMS], b: &[u64; MINHASH_PERMS]) -> f64 {
    let matches = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
    matches as f64 / MINHASH_PERMS as f64
}

// ---------------------------------------------------------------------------
// Union-Find + Winner Selection + Graph Rewrite
// ---------------------------------------------------------------------------

struct UnionFind {
    parent: Vec<usize>,
    members: Vec<Vec<usize>>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
            members: (0..n).map(|i| vec![i]).collect(),
        }
    }

    fn find(&mut self, x: usize) -> usize {
        if self.parent[x] != x {
            let root = self.find(self.parent[x]);
            self.parent[x] = root;
        }
        self.parent[x]
    }

    fn union(&mut self, a: usize, b: usize) -> bool {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return false;
        }
        let (keep, drop) = if ra < rb { (ra, rb) } else { (rb, ra) };
        self.parent[drop] = keep;
        let moved = std::mem::take(&mut self.members[drop]);
        self.members[keep].extend(moved);
        true
    }
}

/// Evaluates all 6 fail-closed guards across EVERY cross-component pair before allowing a union,
/// preventing transitive guard bypasses through intermediate `"unknown"`-language or empty-file nodes.
fn check_component_merge_guards(
    graph: &AtlasGraph,
    uf: &mut UnionFind,
    a: usize,
    b: usize,
) -> Result<(), (&'static str, String)> {
    let ra = uf.find(a);
    let rb = uf.find(b);
    if ra == rb {
        return Ok(());
    }
    check_merge_guards(graph, a as u32, b as u32)?;
    for &u in &uf.members[ra] {
        for &v in &uf.members[rb] {
            if (u == a && v == b) || (u == b && v == a) {
                continue;
            }
            check_merge_guards(graph, u as u32, v as u32)?;
        }
    }
    Ok(())
}

fn winner_priority(graph: &AtlasGraph, a: usize, b: usize) -> std::cmp::Ordering {
    let na = &graph.nodes[a];
    let nb = &graph.nodes[b];
    let kind_rank = |k: &NodeKind| -> u8 {
        if k.is_code_symbol() {
            3
        } else if k.is_non_code_modal() {
            2
        } else {
            1
        }
    };
    nb.confidence
        .cmp(&na.confidence)
        .then_with(|| kind_rank(&nb.kind).cmp(&kind_rank(&na.kind)))
        .then_with(|| (!nb.source_file.is_empty()).cmp(&(!na.source_file.is_empty())))
        .then_with(|| graph.degree(b as u32).cmp(&graph.degree(a as u32)))
        .then_with(|| na.canonical_id.cmp(&nb.canonical_id))
}

/// Run 3-tier entity deduplication with all 6 fail-closed false-merge guards.
pub fn deduplicate_graph(graph: &mut AtlasGraph) -> DedupReport {
    let none: Option<fn(&AtlasNode, &AtlasNode, f64) -> bool> = None;
    deduplicate_graph_with_hook(graph, none)
}

fn is_low_entropy_or_short(norm: &str) -> bool {
    norm.chars().count() < 4 || shannon_entropy(norm) < 2.5 || is_generic_stop_name(norm)
}

fn record_guard_block(
    report: &mut DedupReport,
    graph: &AtlasGraph,
    a: usize,
    b: usize,
    guard: &str,
    reason: String,
    count: usize,
) {
    *report
        .guard_block_counts
        .entry(guard.to_string())
        .or_insert(0) += count;
    if report.blocked_by_guards.len() < MAX_BLOCKED_SAMPLE {
        report.blocked_by_guards.push(DedupBlocked {
            left_canonical: graph.nodes[a].canonical_id.clone(),
            right_canonical: graph.nodes[b].canonical_id.clone(),
            guard: guard.to_string(),
            reason,
        });
    }
}

fn pass1_bucket_candidates(graph: &AtlasGraph, indices: &[usize]) -> Vec<(usize, usize)> {
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    let in_bucket: std::collections::HashSet<usize> = indices.iter().copied().collect();

    // 1. Same-file groups (and empty-source_file nodes).
    let mut by_file: HashMap<&str, Vec<usize>> = HashMap::new();
    for &idx in indices {
        by_file
            .entry(graph.nodes[idx].source_file.as_str())
            .or_default()
            .push(idx);
    }
    for (file, group) in &by_file {
        if file.is_empty() {
            // Nodes without a source_file can match any node in the bucket; cap to avoid O(K^2).
            for &u in group.iter().take(PASS1_FILE_GROUP_CAP) {
                for &v in indices.iter().take(PASS1_FILE_GROUP_CAP) {
                    if u != v {
                        pairs.push((u.min(v), u.max(v)));
                    }
                }
            }
            continue;
        }
        if group.len() <= 1 {
            continue;
        }
        let capped = group.len().min(PASS1_FILE_GROUP_CAP);
        for p in 0..capped {
            for q in (p + 1)..capped {
                let a = group[p].min(group[q]);
                let b = group[p].max(group[q]);
                pairs.push((a, b));
            }
        }
    }

    // 2. Explicit bridge edges & 3. Shared neighbors via bounded inverted index.
    let mut nbr_postings: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut seen_nbrs: Vec<u32> = Vec::new();
    for &idx in indices {
        let u = idx as u32;
        seen_nbrs.clear();
        for &eid in graph
            .out_edge_ids(u)
            .iter()
            .chain(graph.in_edge_ids(u).iter())
        {
            let Some(edge) = graph.edges.get(eid as usize) else {
                continue;
            };
            let other = if edge.src == u { edge.tgt } else { edge.src };
            if other == u {
                continue;
            }
            if matches!(
                edge.relation.as_str(),
                "same_type_as" | "scip_impl" | "cites" | "alias_of"
            ) && in_bucket.contains(&(other as usize))
            {
                let oi = other as usize;
                pairs.push((idx.min(oi), idx.max(oi)));
            }
            seen_nbrs.push(other);
        }
        seen_nbrs.sort_unstable();
        seen_nbrs.dedup();
        for &nbr in &seen_nbrs {
            let entry = nbr_postings.entry(nbr).or_default();
            if entry.len() <= PASS1_NEIGHBOR_POSTING_CAP {
                entry.push(idx);
            }
        }
    }

    for posting in nbr_postings.values() {
        if posting.len() <= 1 || posting.len() > PASS1_NEIGHBOR_POSTING_CAP {
            continue;
        }
        for p in 0..posting.len() {
            for q in (p + 1)..posting.len() {
                let a = posting[p].min(posting[q]);
                let b = posting[p].max(posting[q]);
                pairs.push((a, b));
            }
        }
    }

    pairs.sort_unstable();
    pairs.dedup();
    pairs
}

/// Run 3-tier entity deduplication with an optional Pass 3 `--dedup-llm` tie-breaker callback.
///
/// The tie-breaker is only invoked on borderline candidates (`75.0 <= score < 88.0`) that
/// have ALREADY cleared all 6 fail-closed false-merge guards.
pub fn deduplicate_graph_with_hook<F>(
    graph: &mut AtlasGraph,
    mut llm_tiebreaker: Option<F>,
) -> DedupReport
where
    F: FnMut(&AtlasNode, &AtlasNode, f64) -> bool,
{
    let n = graph.node_count();
    let mut report = DedupReport {
        nodes_before: n,
        nodes_after: n,
        merged_count: 0,
        merges: Vec::new(),
        blocked_by_guards: Vec::new(),
        guard_block_counts: BTreeMap::new(),
    };
    if n <= 1 {
        return report;
    }

    let mut uf = UnionFind::new(n);
    let mut merge_records: Vec<(usize, usize, String, f64)> = Vec::new();

    // Stage 0: Exact canonical_id collision resolution (total-order).
    let mut by_canon: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (i, node) in graph.nodes.iter().enumerate() {
        by_canon
            .entry(node.canonical_id.clone())
            .or_default()
            .push(i);
    }
    for mut indices in by_canon.into_values() {
        if indices.len() <= 1 {
            continue;
        }
        indices.sort_by(|&a, &b| winner_priority(graph, a, b));
        let keeper = indices[0];
        for &other in indices.iter().skip(1) {
            if uf.union(keeper, other) {
                merge_records.push((keeper, other, "stage0_exact_id".to_string(), 100.0));
            }
        }
    }

    // Pass 1: NFKC + casefold exact label match with Shannon entropy >= 2.5 and all 6 guards.
    let norm_labels: Vec<String> = graph
        .nodes
        .iter()
        .map(|nd| normalize_label(&nd.label))
        .collect();
    let low_entropy: Vec<bool> = norm_labels
        .iter()
        .map(|nl| nl.is_empty() || is_low_entropy_or_short(nl))
        .collect();
    let mut by_norm: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, nl) in norm_labels.iter().enumerate() {
        if !nl.is_empty() {
            by_norm.entry(nl.as_str()).or_default().push(i);
        }
    }
    for (nl, indices) in &by_norm {
        if indices.len() <= 1 {
            continue;
        }
        if is_low_entropy_or_short(nl) {
            let total_pairs = indices.len().saturating_mul(indices.len() - 1) / 2;
            record_guard_block(
                &mut report,
                graph,
                indices[0],
                indices[1],
                "low_entropy_or_short",
                format!(
                    "refusing low-entropy/short/generic label bucket '{}' ({} nodes)",
                    nl,
                    indices.len()
                ),
                total_pairs,
            );
            continue;
        }

        if indices.len() <= PASS1_EXACT_BUCKET_LIMIT {
            for pos_a in 0..indices.len() {
                for pos_b in (pos_a + 1)..indices.len() {
                    let a = indices[pos_a];
                    let b = indices[pos_b];
                    if uf.find(a) == uf.find(b) {
                        continue;
                    }
                    match check_component_merge_guards(graph, &mut uf, a, b) {
                        Ok(()) => {
                            if uf.union(a, b) {
                                merge_records.push((a, b, "pass1_exact_nfkc".to_string(), 100.0));
                            }
                        }
                        Err((guard, reason)) => {
                            record_guard_block(&mut report, graph, a, b, guard, reason, 1);
                        }
                    }
                }
            }
        } else {
            // Bounded Pass-1 candidate generation: pairs in distinct files with neither an
            // explicit bridge nor a shared neighbor are guaranteed to be rejected by
            // `distinct_file_homonym` without enumerating O(K^2) pairs.
            let candidates = pass1_bucket_candidates(graph, indices);
            let total_pairs = indices.len().saturating_mul(indices.len() - 1) / 2;
            let skipped = total_pairs.saturating_sub(candidates.len());
            if skipped > 0 {
                record_guard_block(
                    &mut report,
                    graph,
                    indices[0],
                    indices[1],
                    "distinct_file_homonym",
                    format!(
                        "skipped {skipped} disjoint distinct-file homonym pairs in '{}' bucket ({} nodes)",
                        nl,
                        indices.len()
                    ),
                    skipped,
                );
            }
            for (a, b) in candidates {
                if uf.find(a) == uf.find(b) {
                    continue;
                }
                match check_component_merge_guards(graph, &mut uf, a, b) {
                    Ok(()) => {
                        if uf.union(a, b) {
                            merge_records.push((a, b, "pass1_exact_nfkc".to_string(), 100.0));
                        }
                    }
                    Err((guard, reason)) => {
                        record_guard_block(&mut report, graph, a, b, guard, reason, 1);
                    }
                }
            }
        }
    }

    // Pass 2: 128-perm Mersenne-prime MinHash/LSH + Jaro-Winkler + Damerau-Levenshtein + +5.0 same-community boost.
    let params = build_minhash_params();
    let sigs: Vec<Option<[u64; MINHASH_PERMS]>> = norm_labels
        .iter()
        .enumerate()
        .map(|(i, nl)| {
            if low_entropy[i] {
                None
            } else {
                let sh = shingle_hashes(nl);
                Some(compute_minhash_signature(&sh, &params))
            }
        })
        .collect();

    let mut candidate_pairs: Vec<(u32, u32)> = Vec::new();
    if n <= 200 {
        for a in 0..n {
            if low_entropy[a] {
                continue;
            }
            for b in (a + 1)..n {
                if low_entropy[b] || norm_labels[a] == norm_labels[b] || uf.find(a) == uf.find(b) {
                    continue;
                }
                candidate_pairs.push((a as u32, b as u32));
            }
        }
    } else {
        for band in 0..LSH_BANDS {
            let start = band * LSH_ROWS;
            let mut buckets: HashMap<[u64; LSH_ROWS], Vec<usize>> = HashMap::new();
            for (i, sig_opt) in sigs.iter().enumerate() {
                let Some(sig) = sig_opt else {
                    continue;
                };
                let key = [sig[start], sig[start + 1], sig[start + 2], sig[start + 3]];
                buckets.entry(key).or_default().push(i);
            }
            for bucket in buckets.values() {
                if bucket.len() <= 1 || bucket.len() > 64 {
                    continue;
                }
                for p in 0..bucket.len() {
                    for q in (p + 1)..bucket.len() {
                        let a = bucket[p].min(bucket[q]);
                        let b = bucket[p].max(bucket[q]);
                        if norm_labels[a] == norm_labels[b]
                            || uf.find(a) == uf.find(b)
                            || !kinds_compatible(&graph.nodes[a].kind, &graph.nodes[b].kind)
                        {
                            continue;
                        }
                        candidate_pairs.push((a as u32, b as u32));
                    }
                }
            }
        }
        candidate_pairs.sort_unstable();
        candidate_pairs.dedup();
    }

    for (a_u32, b_u32) in candidate_pairs {
        let a = a_u32 as usize;
        let b = b_u32 as usize;
        if uf.find(a) == uf.find(b) {
            continue;
        }
        let na = &norm_labels[a];
        let nb = &norm_labels[b];
        let (Some(sig_a), Some(sig_b)) = (&sigs[a], &sigs[b]) else {
            continue;
        };
        let jw = jaro_winkler(na, nb);
        let max_len = na.chars().count().max(nb.chars().count()).max(1);
        let dl = damerau_levenshtein(na, nb);
        let dl_sim = 1.0 - (dl as f64 / max_len as f64);
        let mh = minhash_similarity(sig_a, sig_b);

        let mut score = 100.0 * (0.45 * jw + 0.35 * dl_sim + 0.20 * mh);
        let same_comm = graph.nodes[a].community.is_some()
            && graph.nodes[a].community == graph.nodes[b].community;
        if same_comm {
            score += 5.0;
        }

        // Only evaluate guards when lexical similarity actually proposes a merge or borderline tie-break.
        let is_pass2_hit = score >= 88.0 && (jw >= 0.85 || dl_sim >= 0.80);
        let is_borderline = !is_pass2_hit && score >= 70.0 && (jw >= 0.78 || dl_sim >= 0.68);
        if !is_pass2_hit && !is_borderline {
            continue;
        }

        match check_component_merge_guards(graph, &mut uf, a, b) {
            Ok(()) => {
                if is_pass2_hit {
                    if uf.union(a, b) {
                        merge_records.push((a, b, "pass2_minhash_fuzzy".to_string(), score));
                    }
                } else if let Some(ref mut hook) = llm_tiebreaker {
                    if hook(&graph.nodes[a], &graph.nodes[b], score) && uf.union(a, b) {
                        merge_records.push((a, b, "pass3_llm_tiebreaker".to_string(), score));
                    }
                }
            }
            Err((guard, reason)) => {
                record_guard_block(&mut report, graph, a, b, guard, reason, 1);
            }
        }
    }

    if merge_records.is_empty() {
        return report;
    }

    // Group nodes by union-find component and pick canonical winner per component.
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for i in 0..n {
        groups.entry(uf.find(i)).or_default().push(i);
    }

    let mut old_to_winner: Vec<usize> = vec![0; n];
    let mut surviving_nodes: Vec<(usize, AtlasNode)> = Vec::with_capacity(groups.len());

    for mut members in groups.into_values() {
        members.sort_by(|&a, &b| winner_priority(graph, a, b));
        let winner_old = members[0];
        let mut merged_node = graph.nodes[winner_old].clone();
        let mut aliases: BTreeSet<String> = BTreeSet::new();

        for &m in &members {
            old_to_winner[m] = winner_old;
            if m != winner_old {
                let loser = &graph.nodes[m];
                aliases.insert(loser.canonical_id.clone());
                if merged_node.rationale.is_none() && loser.rationale.is_some() {
                    merged_node.rationale = loser.rationale.clone();
                }
                for (k, v) in &loser.metadata {
                    merged_node
                        .metadata
                        .entry(k.clone())
                        .or_insert_with(|| v.clone());
                }
            }
        }
        if !aliases.is_empty() {
            let alias_csv: String = aliases.into_iter().collect::<Vec<_>>().join(",");
            merged_node
                .metadata
                .insert("merged_aliases".to_string(), alias_csv);
        }
        surviving_nodes.push((winner_old, merged_node));
    }

    // Sort surviving nodes canonically by canonical_id and build old_idx -> new_u32 map.
    surviving_nodes.sort_by(|a, b| a.1.canonical_id.cmp(&b.1.canonical_id));
    let mut winner_old_to_new: HashMap<usize, u32> = HashMap::with_capacity(surviving_nodes.len());
    let mut new_nodes: Vec<AtlasNode> = Vec::with_capacity(surviving_nodes.len());
    for (new_idx, (winner_old, mut node)) in surviving_nodes.into_iter().enumerate() {
        node.id = new_idx as u32;
        winner_old_to_new.insert(winner_old, new_idx as u32);
        new_nodes.push(node);
    }

    let mut old_to_new: Vec<u32> = vec![0; n];
    for i in 0..n {
        old_to_new[i] = winner_old_to_new[&old_to_winner[i]];
    }

    // Build final merge audit entries with canonical kept/merged IDs.
    for (a, b, stage, score) in merge_records {
        let kept_old = old_to_winner[a];
        let loser_old = if a == kept_old { b } else { a };
        if kept_old != loser_old {
            report.merges.push(DedupMerge {
                kept_canonical: graph.nodes[kept_old].canonical_id.clone(),
                merged_canonical: graph.nodes[loser_old].canonical_id.clone(),
                stage,
                score,
            });
        }
    }

    // Remap & fold edges deterministically.
    let mut edge_groups: BTreeMap<(u32, u32, String), Vec<AtlasEdge>> = BTreeMap::new();
    for edge in &graph.edges {
        let old_src = edge.src as usize;
        let old_tgt = edge.tgt as usize;
        if old_src >= n || old_tgt >= n {
            continue;
        }
        let new_src = old_to_new[old_src];
        let new_tgt = old_to_new[old_tgt];
        // Drop self-loops created solely by merging two endpoints together.
        if old_src != old_tgt && new_src == new_tgt {
            continue;
        }
        let mut remapped = edge.clone();
        remapped.src = new_src;
        remapped.tgt = new_tgt;
        edge_groups
            .entry((new_src, new_tgt, remapped.relation.clone()))
            .or_default()
            .push(remapped);
    }

    let mut new_edges: Vec<AtlasEdge> = Vec::with_capacity(edge_groups.len());
    for ((_, _, _), mut group) in edge_groups {
        group.sort_by(|a, b| {
            b.confidence
                .cmp(&a.confidence)
                .then_with(|| b.confidence_score.total_cmp(&a.confidence_score))
                .then_with(|| a.source_file.cmp(&b.source_file))
                .then_with(|| a.source_location.cmp(&b.source_location))
        });
        let mut primary = group[0].clone();
        let primary_site = if !primary.source_location.is_empty() {
            primary.source_location.clone()
        } else {
            primary.source_file.clone()
        };
        let mut also: BTreeSet<String> = primary.also_seen.iter().cloned().collect();
        for other in group.iter().skip(1) {
            if other.confidence > primary.confidence {
                primary.confidence = other.confidence;
            }
            if other.confidence_score > primary.confidence_score {
                primary.confidence_score = other.confidence_score;
            }
            if other.weight > primary.weight {
                primary.weight = other.weight;
            }
            let site = if !other.source_location.is_empty() {
                other.source_location.clone()
            } else {
                other.source_file.clone()
            };
            if !site.is_empty() && site != primary_site {
                also.insert(site);
            }
            for s in &other.also_seen {
                if s != &primary_site {
                    also.insert(s.clone());
                }
            }
            for (k, v) in &other.metadata {
                primary
                    .metadata
                    .entry(k.clone())
                    .or_insert_with(|| v.clone());
            }
        }
        primary.also_seen = also.into_iter().collect();
        new_edges.push(primary);
    }
    new_edges.sort_by(|a, b| {
        a.src
            .cmp(&b.src)
            .then_with(|| a.tgt.cmp(&b.tgt))
            .then_with(|| a.relation.cmp(&b.relation))
            .then_with(|| a.source_file.cmp(&b.source_file))
            .then_with(|| a.source_location.cmp(&b.source_location))
    });
    for (i, e) in new_edges.iter_mut().enumerate() {
        e.id = i as u32;
    }

    // Remap hyperedges.
    let mut new_hyperedges: Vec<Hyperedge> = Vec::with_capacity(graph.hyperedges.len());
    for he in &graph.hyperedges {
        let mut mapped_ids: BTreeSet<u32> = BTreeSet::new();
        for &old_id in &he.node_ids {
            if (old_id as usize) < n {
                mapped_ids.insert(old_to_new[old_id as usize]);
            }
        }
        if !mapped_ids.is_empty() {
            new_hyperedges.push(Hyperedge {
                id: he.id.clone(),
                label: he.label.clone(),
                node_ids: mapped_ids.into_iter().collect(),
                relation: he.relation.clone(),
                confidence: he.confidence,
            });
        }
    }

    // Remap community member lists cleanly.
    for comm in &mut graph.communities {
        let mut remapped: BTreeSet<u32> = BTreeSet::new();
        for &old_id in &comm.members {
            if (old_id as usize) < n {
                remapped.insert(old_to_new[old_id as usize]);
            }
        }
        comm.members = remapped.into_iter().collect();
    }
    graph.communities.retain(|c| !c.members.is_empty());

    graph.nodes = new_nodes;
    graph.edges = new_edges;
    graph.hyperedges = new_hyperedges;
    graph.rebuild_csr();

    report.nodes_after = graph.node_count();
    report.merged_count = report.nodes_before.saturating_sub(report.nodes_after);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::build_graph;
    use crate::types::{Confidence, ExtractedUnit, RawEdge, RawNode};

    fn mk_node(id: &str, label: &str, kind: NodeKind, lang: &str, file: &str) -> RawNode {
        RawNode {
            canonical_id: id.to_string(),
            label: label.to_string(),
            kind,
            language: lang.to_string(),
            source_file: file.to_string(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::new(),
        }
    }

    fn build_from_nodes_edges(nodes: Vec<RawNode>, edges: Vec<RawEdge>) -> AtlasGraph {
        build_graph(
            "dedup-test",
            &[ExtractedUnit {
                source_file: "test".to_string(),
                content_sha256: "t".to_string(),
                language: "rust".to_string(),
                tier: "ast".to_string(),
                nodes,
                edges,
                hyperedges: Vec::new(),
                unresolved_calls: Vec::new(),
            }],
        )
    }

    #[test]
    fn merges_nfkc_exact_and_fuzzy_same_file_duplicates() {
        let mut g = build_from_nodes_edges(
            vec![
                mk_node(
                    "src/pay.rs::PaymentProcessor",
                    "PaymentProcessor",
                    NodeKind::Struct,
                    "rust",
                    "src/pay.rs",
                ),
                // Fullwidth NFKC variant in same file
                mk_node(
                    "src/pay.rs::PaymentProcessor_alt",
                    "ＰaymentProcessor",
                    NodeKind::Struct,
                    "rust",
                    "src/pay.rs",
                ),
                // Fuzzy typo in same file
                mk_node(
                    "src/pay.rs::PaymentProccessor",
                    "PaymentProccessor",
                    NodeKind::Struct,
                    "rust",
                    "src/pay.rs",
                ),
            ],
            Vec::new(),
        );
        let report = deduplicate_graph(&mut g);
        assert_eq!(report.nodes_before, 3);
        assert_eq!(report.nodes_after, 1);
        assert_eq!(report.merged_count, 2);
    }

    #[test]
    fn all_six_fail_closed_guards_block_false_merges() {
        // 1. Distinct file homonym guard (User in auth/models.py vs billing/models.py with disjoint neighborhoods)
        let mut g1 = build_from_nodes_edges(
            vec![
                mk_node(
                    "auth::UserAccount",
                    "UserAccount",
                    NodeKind::Class,
                    "python",
                    "auth/models.py",
                ),
                mk_node(
                    "billing::UserAccount",
                    "UserAccount",
                    NodeKind::Class,
                    "python",
                    "billing/models.py",
                ),
            ],
            Vec::new(),
        );
        let r1 = deduplicate_graph(&mut g1);
        assert_eq!(r1.nodes_after, 2);
        assert!(r1.guard_block_counts.contains_key("distinct_file_homonym"));

        // 2. Incompatible NodeKind guard (Table vs Function, CobolCopybook vs Workflow)
        let mut g2 = build_from_nodes_edges(
            vec![
                mk_node(
                    "sql::AccountLedger",
                    "AccountLedger",
                    NodeKind::Table,
                    "sql",
                    "schema.sql",
                ),
                mk_node(
                    "fn::AccountLedger",
                    "AccountLedger",
                    NodeKind::Function,
                    "sql",
                    "schema.sql",
                ),
                mk_node(
                    "cb::PayrollRecord",
                    "PayrollRecord",
                    NodeKind::CobolCopybook,
                    "cobol",
                    "pay.cbl",
                ),
                mk_node(
                    "wf::PayrollRecord",
                    "PayrollRecord",
                    NodeKind::Workflow,
                    "cobol",
                    "pay.cbl",
                ),
            ],
            Vec::new(),
        );
        let r2 = deduplicate_graph(&mut g2);
        assert_eq!(r2.nodes_after, 4);
        assert!(r2.guard_block_counts.contains_key("incompatible_node_kind"));

        // 3. Cross-language homonym guard
        let mut g3 = build_from_nodes_edges(
            vec![
                mk_node(
                    "rs::TokenValidator",
                    "TokenValidator",
                    NodeKind::Struct,
                    "rust",
                    "shared.txt",
                ),
                mk_node(
                    "py::TokenValidator",
                    "TokenValidator",
                    NodeKind::Class,
                    "python",
                    "shared.txt",
                ),
            ],
            Vec::new(),
        );
        let r3 = deduplicate_graph(&mut g3);
        assert_eq!(r3.nodes_after, 2);
        assert!(r3.guard_block_counts.contains_key("cross_language_homonym"));

        // 4. Low-entropy / short-label guard (init, run, id, data, main)
        let mut g4 = build_from_nodes_edges(
            vec![
                mk_node("a::init", "init", NodeKind::Function, "rust", "src/a.rs"),
                mk_node("b::init", "init", NodeKind::Function, "rust", "src/a.rs"),
                mk_node("a::data", "data", NodeKind::Function, "rust", "src/a.rs"),
                mk_node("b::data", "data", NodeKind::Function, "rust", "src/a.rs"),
            ],
            Vec::new(),
        );
        let r4 = deduplicate_graph(&mut g4);
        assert_eq!(r4.nodes_after, 4);
        assert!(r4.guard_block_counts.contains_key("low_entropy_or_short"));

        // 5. Version / numeric suffix guard (Handler1/Handler2, SHA256/SHA512)
        let mut g5 = build_from_nodes_edges(
            vec![
                mk_node(
                    "a::RequestHandler1",
                    "RequestHandler1",
                    NodeKind::Struct,
                    "rust",
                    "src/h.rs",
                ),
                mk_node(
                    "b::RequestHandler2",
                    "RequestHandler2",
                    NodeKind::Struct,
                    "rust",
                    "src/h.rs",
                ),
                mk_node(
                    "a::DigestSHA256",
                    "DigestSHA256",
                    NodeKind::Function,
                    "rust",
                    "src/h.rs",
                ),
                mk_node(
                    "b::DigestSHA512",
                    "DigestSHA512",
                    NodeKind::Function,
                    "rust",
                    "src/h.rs",
                ),
            ],
            Vec::new(),
        );
        let r5 = deduplicate_graph(&mut g5);
        assert_eq!(r5.nodes_after, 4);
        assert!(r5
            .guard_block_counts
            .contains_key("version_or_numeric_suffix"));

        // 6. Antonym / polarity guard (encode/decode, allow/deny, tx/rx, read/write)
        let mut g6 = build_from_nodes_edges(
            vec![
                mk_node(
                    "a::encodePayload",
                    "encodePayload",
                    NodeKind::Function,
                    "rust",
                    "src/c.rs",
                ),
                mk_node(
                    "b::decodePayload",
                    "decodePayload",
                    NodeKind::Function,
                    "rust",
                    "src/c.rs",
                ),
                mk_node(
                    "a::allowTraffic",
                    "allowTraffic",
                    NodeKind::Function,
                    "rust",
                    "src/c.rs",
                ),
                mk_node(
                    "b::denyTraffic",
                    "denyTraffic",
                    NodeKind::Function,
                    "rust",
                    "src/c.rs",
                ),
                mk_node(
                    "a::txChannelBuffer",
                    "txChannelBuffer",
                    NodeKind::Struct,
                    "rust",
                    "src/c.rs",
                ),
                mk_node(
                    "b::rxChannelBuffer",
                    "rxChannelBuffer",
                    NodeKind::Struct,
                    "rust",
                    "src/c.rs",
                ),
            ],
            Vec::new(),
        );
        let r6 = deduplicate_graph(&mut g6);
        assert_eq!(r6.nodes_after, 6);
        assert!(r6.guard_block_counts.contains_key("antonym_polarity"));
    }

    #[test]
    fn pass3_llm_hook_respects_guards_and_can_confirm_borderline() {
        let mut g = build_from_nodes_edges(
            vec![
                mk_node(
                    "src/auth.rs::AuthTokenManager",
                    "AuthTokenManager",
                    NodeKind::Struct,
                    "rust",
                    "src/auth.rs",
                ),
                mk_node(
                    "src/auth.rs::AuthTokenMgrSvc",
                    "AuthTokenMgrSvc",
                    NodeKind::Struct,
                    "rust",
                    "src/auth.rs",
                ),
            ],
            Vec::new(),
        );
        let mut hook_called = false;
        let report = deduplicate_graph_with_hook(
            &mut g,
            Some(|_a: &AtlasNode, _b: &AtlasNode, _score: f64| {
                hook_called = true;
                true
            }),
        );
        assert!(hook_called);
        assert_eq!(report.nodes_after, 1);

        // Even with an always-yes LLM hook, fail-closed guards still block antonyms & versions.
        let mut guarded = build_from_nodes_edges(
            vec![
                mk_node(
                    "src/c.rs::encodeRecordPayload",
                    "encodeRecordPayload",
                    NodeKind::Function,
                    "rust",
                    "src/c.rs",
                ),
                mk_node(
                    "src/c.rs::decodeRecordPayload",
                    "decodeRecordPayload",
                    NodeKind::Function,
                    "rust",
                    "src/c.rs",
                ),
            ],
            Vec::new(),
        );
        let mut blocked_hook_called = false;
        let rep2 = deduplicate_graph_with_hook(
            &mut guarded,
            Some(|_: &AtlasNode, _: &AtlasNode, _: f64| {
                blocked_hook_called = true;
                true
            }),
        );
        assert!(!blocked_hook_called);
        assert_eq!(rep2.nodes_after, 2);
        assert!(rep2.guard_block_counts.contains_key("antonym_polarity"));
    }

    #[test]
    fn acronym_camelcase_antonyms_and_transitive_bridge_bypass_are_blocked() {
        let mut g = build_from_nodes_edges(
            vec![
                mk_node(
                    "src/io.java::IOEncoderService",
                    "IOEncoderService",
                    NodeKind::Class,
                    "java",
                    "src/io.java",
                ),
                mk_node(
                    "src/io.java::IODecoderService",
                    "IODecoderService",
                    NodeKind::Class,
                    "java",
                    "src/io.java",
                ),
                mk_node(
                    "src/http.go::HTTPRequestHandler",
                    "HTTPRequestHandler",
                    NodeKind::Struct,
                    "go",
                    "src/http.go",
                ),
                mk_node(
                    "src/http.go::HTTPResponseHandler",
                    "HTTPResponseHandler",
                    NodeKind::Struct,
                    "go",
                    "src/http.go",
                ),
                // Transitive bypass attempt: Rust <-> unknown/empty-file bridge <-> Python
                mk_node(
                    "rs::SettlementEngine",
                    "SettlementEngine",
                    NodeKind::Struct,
                    "rust",
                    "src/settle.rs",
                ),
                mk_node(
                    "bridge::SettlementEngine",
                    "SettlementEngine",
                    NodeKind::Struct,
                    "unknown",
                    "",
                ),
                mk_node(
                    "py::SettlementEngine",
                    "SettlementEngine",
                    NodeKind::Class,
                    "python",
                    "pkg/settle.py",
                ),
            ],
            Vec::new(),
        );
        let rep = deduplicate_graph(&mut g);
        assert!(g.id_to_idx.contains_key("src/io.java::IOEncoderService"));
        assert!(g.id_to_idx.contains_key("src/io.java::IODecoderService"));
        assert!(g.id_to_idx.contains_key("src/http.go::HTTPRequestHandler"));
        assert!(g.id_to_idx.contains_key("src/http.go::HTTPResponseHandler"));
        assert!(g.id_to_idx.contains_key("rs::SettlementEngine"));
        assert!(g.id_to_idx.contains_key("py::SettlementEngine"));
        assert!(rep.guard_block_counts.contains_key("antonym_polarity"));
        assert!(rep
            .guard_block_counts
            .contains_key("cross_language_homonym"));
    }

    #[test]
    fn large_homonym_buckets_stay_bounded_in_memory_and_time() {
        let count = 600usize;
        let mut nodes = Vec::with_capacity(count * 2 + 2);
        for i in 0..count {
            let file = format!("pkg_{i}/worker.py");
            nodes.push(mk_node(
                &format!("{file}::process_payload"),
                "process_payload",
                NodeKind::Function,
                "python",
                &file,
            ));
            nodes.push(mk_node(
                &format!("{file}::run"),
                "run",
                NodeKind::Function,
                "python",
                &file,
            ));
        }
        // Two bridged nodes inside the large bucket should still merge.
        let bridge = RawEdge {
            src_canonical: "pkg_0/worker.py::process_payload".to_string(),
            tgt_canonical: "pkg_1/worker.py::process_payload".to_string(),
            relation: "same_type_as".to_string(),
            confidence: Confidence::Extracted,
            confidence_score: 1.0,
            weight: 1.0,
            source_file: "pkg_0/worker.py".to_string(),
            source_location: "pkg_0/worker.py:1".to_string(),
            context: String::new(),
            metadata: BTreeMap::new(),
        };
        let mut g = build_from_nodes_edges(nodes, vec![bridge]);
        let rep = deduplicate_graph(&mut g);
        assert_eq!(rep.merged_count, 1);
        assert!(
            rep.blocked_by_guards.len() <= MAX_BLOCKED_SAMPLE,
            "blocked_by_guards sample exceeded cap: {}",
            rep.blocked_by_guards.len()
        );
        let expected_pairs = count * (count - 1) / 2;
        assert_eq!(
            rep.guard_block_counts
                .get("low_entropy_or_short")
                .copied()
                .unwrap_or(0),
            expected_pairs
        );
        assert!(
            rep.guard_block_counts
                .get("distinct_file_homonym")
                .copied()
                .unwrap_or(0)
                >= expected_pairs - 1
        );
    }

    #[test]
    fn dedup_never_merges_distinct_functions_owners_lines_or_bodies() {
        let mut f_install = mk_node(
            "rust::src/hooks.rs::install_hooks",
            "install_hooks",
            NodeKind::Function,
            "rust",
            "src/hooks.rs",
        );
        f_install.source_line = 100;
        let mut f_uninstall = mk_node(
            "rust::src/hooks.rs::uninstall_hooks",
            "uninstall_hooks",
            NodeKind::Function,
            "rust",
            "src/hooks.rs",
        );
        f_uninstall.source_line = 180;

        let mut f_dash = mk_node(
            "rust::src/privacy.rs::is_left_boundary_no_dash",
            "is_left_boundary_no_dash",
            NodeKind::Function,
            "rust",
            "src/privacy.rs",
        );
        f_dash.source_line = 940;
        let mut f_dot = mk_node(
            "rust::src/privacy.rs::is_left_boundary_no_dot",
            "is_left_boundary_no_dot",
            NodeKind::Function,
            "rust",
            "src/privacy.rs",
        );
        f_dot.source_line = 950;

        let mut sha256_comp = mk_node(
            "rust::src/crypto.rs::Sha256::compress",
            "compress",
            NodeKind::Method,
            "rust",
            "src/crypto.rs",
        );
        sha256_comp
            .metadata
            .insert("owner".to_string(), "Sha256".to_string());
        sha256_comp.source_line = 40;
        let mut sha1_comp = mk_node(
            "rust::src/crypto.rs::Sha1::compress",
            "compress",
            NodeKind::Method,
            "rust",
            "src/crypto.rs",
        );
        sha1_comp
            .metadata
            .insert("owner".to_string(), "Sha1".to_string());
        sha1_comp.source_line = 140;

        let mut body_a = mk_node(
            "rust::src/dup.rs::compute_rate_a",
            "compute_rate",
            NodeKind::Function,
            "rust",
            "src/dup.rs",
        );
        body_a
            .metadata
            .insert("body_hash".to_string(), "aaa".to_string());
        let mut body_b = mk_node(
            "rust::src/dup.rs::compute_rate_b",
            "compute_rate",
            NodeKind::Function,
            "rust",
            "src/dup.rs",
        );
        body_b
            .metadata
            .insert("body_hash".to_string(), "bbb".to_string());

        let mut g = build_from_nodes_edges(
            vec![
                f_install,
                f_uninstall,
                f_dash,
                f_dot,
                sha256_comp,
                sha1_comp,
                body_a,
                body_b,
            ],
            Vec::new(),
        );
        let rep = deduplicate_graph(&mut g);
        assert_eq!(rep.merged_count, 0, "no distinct functions should merge");
        assert_eq!(rep.nodes_after, 8);
        assert!(g
            .id_to_idx
            .contains_key("rust::src/hooks.rs::install_hooks"));
        assert!(g
            .id_to_idx
            .contains_key("rust::src/hooks.rs::uninstall_hooks"));
        assert!(g
            .id_to_idx
            .contains_key("rust::src/privacy.rs::is_left_boundary_no_dash"));
        assert!(g
            .id_to_idx
            .contains_key("rust::src/privacy.rs::is_left_boundary_no_dot"));
        assert!(g
            .id_to_idx
            .contains_key("rust::src/crypto.rs::Sha256::compress"));
        assert!(g
            .id_to_idx
            .contains_key("rust::src/crypto.rs::Sha1::compress"));
    }
}

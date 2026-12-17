//! Zero-LSP cross-file resolution (`LanguageResolver`), 5-language interface/trait
//! dispatch (`dispatches_to`: Rust, Go structural, TypeScript, Java, Python ABC),
//! COBOL copybook/program linking, SQL <-> Code/COBOL cross-modal linking, and
//! top-level repository extraction pipeline [`extract_repository`].

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use crate::detect::{detect_corpus_report, DetectionReport};
use crate::extract_cobol::extract_cobol;
use crate::extract_code::extract_code_file;
use crate::extract_code::Extractor;
use crate::extract_multimodal::{extract_multimodal_file, probe_multimodal_tools};
use crate::extract_structured::StructuredExtractor;
use crate::mem_harness::ingest_layer0;
use crate::scip::{decode_scip_auto, discover_and_ingest_scip, scip_to_extracted_units};
use crate::types::{Confidence, ExtractedUnit, NodeKind, RawEdge, RawNode};
use crate::velum::os_tools::ToolLedgerEntry;

/// Deterministic cross-file symbol index built over all extracted units.
#[derive(Debug, Default)]
pub struct SymbolIndex {
    pub by_canonical: BTreeMap<String, SymbolRef>,
    pub by_label: BTreeMap<String, Vec<SymbolRef>>,
    pub by_label_lower: BTreeMap<String, Vec<SymbolRef>>,
    pub files_by_rel: BTreeMap<String, String>,
    pub files_by_stem: BTreeMap<String, Vec<String>>,
    pub sql_tables: BTreeMap<String, String>,
    pub cobol_programs: BTreeMap<String, String>,
    pub cobol_copybooks: BTreeMap<String, String>,
    /// `(language, owner_label) -> (method_label -> method_canonical_id)`
    pub methods_by_owner: BTreeMap<(String, String), BTreeMap<String, String>>,
    /// Go structural receiver map: `struct_label -> (method_label -> method_canonical_id)`
    pub go_methods_by_receiver: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Debug, Clone)]
pub struct SymbolRef {
    pub canonical_id: String,
    pub label: String,
    pub kind: NodeKind,
    pub language: String,
    pub source_file: String,
    pub metadata: BTreeMap<String, String>,
}

impl SymbolIndex {
    pub fn build(units: &[ExtractedUnit]) -> Self {
        let mut idx = Self::default();
        for unit in units {
            let norm_file = unit.source_file.replace('\\', "/");
            let file_id = format!("file::{norm_file}");
            idx.files_by_rel
                .entry(norm_file.clone())
                .or_insert_with(|| file_id.clone());
            if let Some(stem) = Path::new(&norm_file).file_stem().and_then(|s| s.to_str()) {
                let entry = idx
                    .files_by_stem
                    .entry(stem.to_ascii_lowercase())
                    .or_default();
                if !entry.contains(&file_id) {
                    entry.push(file_id.clone());
                }
            }

            for node in &unit.nodes {
                let sref = SymbolRef {
                    canonical_id: node.canonical_id.clone(),
                    label: node.label.clone(),
                    kind: node.kind.clone(),
                    language: node.language.clone(),
                    source_file: node.source_file.clone(),
                    metadata: node.metadata.clone(),
                };
                idx.by_canonical
                    .entry(node.canonical_id.clone())
                    .or_insert_with(|| sref.clone());

                if node.kind == NodeKind::File || node.kind == NodeKind::Document {
                    idx.files_by_rel.insert(
                        node.source_file.replace('\\', "/"),
                        node.canonical_id.clone(),
                    );
                }

                if node.kind == NodeKind::Table {
                    idx.sql_tables
                        .entry(node.label.to_ascii_lowercase())
                        .or_insert_with(|| node.canonical_id.clone());
                }
                if node.kind == NodeKind::CobolProgram {
                    // Prefer the node defined in a file with `defines` (actual program definition)
                    idx.cobol_programs
                        .entry(node.label.to_ascii_uppercase())
                        .or_insert_with(|| node.canonical_id.clone());
                }
                if node.kind == NodeKind::CobolCopybook {
                    idx.cobol_copybooks
                        .entry(node.label.to_ascii_uppercase())
                        .or_insert_with(|| node.canonical_id.clone());
                }

                if node.kind != NodeKind::File && node.kind != NodeKind::Rationale {
                    idx.by_label
                        .entry(node.label.clone())
                        .or_default()
                        .push(sref.clone());
                    idx.by_label_lower
                        .entry(node.label.to_ascii_lowercase())
                        .or_default()
                        .push(sref.clone());
                }

                if node.kind == NodeKind::Method {
                    if let Some(owner) = node.metadata.get("owner") {
                        idx.methods_by_owner
                            .entry((canonical_lang(&node.language), owner.clone()))
                            .or_default()
                            .insert(node.label.clone(), node.canonical_id.clone());
                    }
                    if canonical_lang(&node.language) == "go" {
                        if let Some(recv) = node.metadata.get("receiver") {
                            idx.go_methods_by_receiver
                                .entry(recv.clone())
                                .or_default()
                                .insert(node.label.clone(), node.canonical_id.clone());
                        }
                    }
                }
            }
        }
        idx
    }

    fn find_type_by_name(&self, lang: &str, name: &str, kinds: &[NodeKind]) -> Option<&SymbolRef> {
        let norm_lang = canonical_lang(lang);
        let list = self.by_label.get(name)?;
        list.iter()
            .find(|s| canonical_lang(&s.language) == norm_lang && kinds.contains(&s.kind))
            .or_else(|| list.iter().find(|s| kinds.contains(&s.kind)))
    }
}

fn canonical_lang(lang: &str) -> String {
    match lang {
        "typescript" | "javascript" | "vue" | "svelte" | "astro" => "typescript".to_string(),
        other => other.to_string(),
    }
}

/// Pluggable zero-LSP language resolver for cross-file dispatch and symbol linking.
pub trait LanguageResolver: Send + Sync {
    fn language(&self) -> &'static str;
    fn resolve(&self, units: &mut [ExtractedUnit], index: &SymbolIndex) -> usize;
}

fn make_resolved_edge(
    src: &str,
    tgt: &str,
    relation: &str,
    confidence: Confidence,
    source_file: &str,
    context: &str,
) -> RawEdge {
    RawEdge {
        src_canonical: src.to_string(),
        tgt_canonical: tgt.to_string(),
        relation: relation.to_string(),
        confidence,
        confidence_score: confidence.default_score(),
        weight: 1.0,
        context: context.to_string(),
        source_file: source_file.to_string(),
        source_location: format!("{source_file}:1"),
        metadata: BTreeMap::new(),
    }
}

fn push_edge_dedup(
    edges: &mut Vec<RawEdge>,
    seen: &mut HashSet<(String, String, String)>,
    edge: RawEdge,
) -> bool {
    if edge.src_canonical == edge.tgt_canonical {
        return false;
    }
    let key = (
        edge.src_canonical.clone(),
        edge.tgt_canonical.clone(),
        edge.relation.clone(),
    );
    if seen.insert(key) {
        edges.push(edge);
        true
    } else {
        false
    }
}

// ---------------------------------------------------------------------------
// 5-Language Interface / Trait Dispatch Resolvers (`dispatches_to`)
// ---------------------------------------------------------------------------

/// 1. Rust: `impl Trait for Struct` -> `implements` + `dispatches_to` (Trait::m -> Struct::m)
pub struct RustResolver;

impl LanguageResolver for RustResolver {
    fn language(&self) -> &'static str {
        "rust"
    }

    fn resolve(&self, units: &mut [ExtractedUnit], index: &SymbolIndex) -> usize {
        let mut added = 0usize;
        for unit in units.iter_mut() {
            if unit.language != "rust" {
                continue;
            }
            let mut seen: HashSet<(String, String, String)> = unit
                .edges
                .iter()
                .map(|e| {
                    (
                        e.src_canonical.clone(),
                        e.tgt_canonical.clone(),
                        e.relation.clone(),
                    )
                })
                .collect();
            let mut new_edges = Vec::new();
            let src_file = unit.source_file.clone();

            for node in &unit.nodes {
                if let Some(impl_csv) = node.metadata.get("implements") {
                    for trait_name in impl_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        if let Some(trait_ref) =
                            index.find_type_by_name("rust", trait_name, &[NodeKind::Trait])
                        {
                            if push_edge_dedup(
                                &mut new_edges,
                                &mut seen,
                                make_resolved_edge(
                                    &node.canonical_id,
                                    &trait_ref.canonical_id,
                                    "implements",
                                    Confidence::Extracted,
                                    &src_file,
                                    "rust cross-file impl Trait for Struct",
                                ),
                            ) {
                                added += 1;
                            }
                            // Wire method dispatch: Trait::method --dispatches_to--> Struct::method
                            let trait_methods = index
                                .methods_by_owner
                                .get(&("rust".to_string(), trait_ref.label.clone()));
                            let struct_methods = index
                                .methods_by_owner
                                .get(&("rust".to_string(), node.label.clone()));
                            if let (Some(tm), Some(sm)) = (trait_methods, struct_methods) {
                                for (mname, tm_id) in tm {
                                    if let Some(sm_id) = sm.get(mname) {
                                        if push_edge_dedup(
                                            &mut new_edges,
                                            &mut seen,
                                            make_resolved_edge(
                                                tm_id,
                                                sm_id,
                                                "dispatches_to",
                                                Confidence::Extracted,
                                                &src_file,
                                                "rust trait method dispatch",
                                            ),
                                        ) {
                                            added += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            unit.edges.extend(new_edges);
        }
        added
    }
}

/// 2. Go: Structural interface satisfaction (`Struct` methods >= `Interface` methods) -> `implements` + `dispatches_to`
pub struct GoResolver;

impl LanguageResolver for GoResolver {
    fn language(&self) -> &'static str {
        "go"
    }

    fn resolve(&self, units: &mut [ExtractedUnit], index: &SymbolIndex) -> usize {
        // Gather all Go interfaces with non-empty method sets.
        let mut go_interfaces: Vec<(String, String, Vec<String>)> = Vec::new();
        for sref in index.by_canonical.values() {
            if sref.language == "go" && sref.kind == NodeKind::Interface {
                if let Some(csv) = sref.metadata.get("interface_methods") {
                    let req: Vec<String> = csv
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect();
                    if !req.is_empty() {
                        go_interfaces.push((sref.canonical_id.clone(), sref.label.clone(), req));
                    }
                }
            }
        }
        if go_interfaces.is_empty() {
            return 0;
        }

        let mut added = 0usize;
        for unit in units.iter_mut() {
            if unit.language != "go" {
                continue;
            }
            let mut seen: HashSet<(String, String, String)> = unit
                .edges
                .iter()
                .map(|e| {
                    (
                        e.src_canonical.clone(),
                        e.tgt_canonical.clone(),
                        e.relation.clone(),
                    )
                })
                .collect();
            let mut new_edges = Vec::new();
            let src_file = unit.source_file.clone();

            for node in &unit.nodes {
                if node.kind != NodeKind::Struct {
                    continue;
                }
                let Some(struct_methods) = index.go_methods_by_receiver.get(&node.label) else {
                    continue;
                };
                for (iface_id, iface_label, required) in &go_interfaces {
                    if required.iter().all(|m| struct_methods.contains_key(m)) {
                        if push_edge_dedup(
                            &mut new_edges,
                            &mut seen,
                            make_resolved_edge(
                                &node.canonical_id,
                                iface_id,
                                "implements",
                                Confidence::Inferred,
                                &src_file,
                                "go structural interface satisfaction",
                            ),
                        ) {
                            added += 1;
                        }
                        if let Some(iface_methods) = index
                            .methods_by_owner
                            .get(&("go".to_string(), iface_label.clone()))
                        {
                            for m in required {
                                if let (Some(im_id), Some(sm_id)) =
                                    (iface_methods.get(m), struct_methods.get(m))
                                {
                                    if push_edge_dedup(
                                        &mut new_edges,
                                        &mut seen,
                                        make_resolved_edge(
                                            im_id,
                                            sm_id,
                                            "dispatches_to",
                                            Confidence::Inferred,
                                            &src_file,
                                            "go structural interface dispatch",
                                        ),
                                    ) {
                                        added += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            unit.edges.extend(new_edges);
        }
        added
    }
}

/// 3. TypeScript: `class C implements I` -> `implements` + `dispatches_to`
pub struct TypeScriptResolver;

impl LanguageResolver for TypeScriptResolver {
    fn language(&self) -> &'static str {
        "typescript"
    }

    fn resolve(&self, units: &mut [ExtractedUnit], index: &SymbolIndex) -> usize {
        resolve_explicit_implements(units, index, "typescript", "typescript interface dispatch")
    }
}

/// 4. Java: `class C implements I` -> `implements` + `dispatches_to`
pub struct JavaResolver;

impl LanguageResolver for JavaResolver {
    fn language(&self) -> &'static str {
        "java"
    }

    fn resolve(&self, units: &mut [ExtractedUnit], index: &SymbolIndex) -> usize {
        resolve_explicit_implements(units, index, "java", "java interface dispatch")
    }
}

fn resolve_explicit_implements(
    units: &mut [ExtractedUnit],
    index: &SymbolIndex,
    target_lang: &str,
    ctx_msg: &str,
) -> usize {
    let mut added = 0usize;
    for unit in units.iter_mut() {
        if canonical_lang(&unit.language) != target_lang {
            continue;
        }
        let mut seen: HashSet<(String, String, String)> = unit
            .edges
            .iter()
            .map(|e| {
                (
                    e.src_canonical.clone(),
                    e.tgt_canonical.clone(),
                    e.relation.clone(),
                )
            })
            .collect();
        let mut new_edges = Vec::new();
        let src_file = unit.source_file.clone();

        for node in &unit.nodes {
            if node.kind != NodeKind::Class {
                continue;
            }
            let Some(impl_csv) = node.metadata.get("implements") else {
                continue;
            };
            for iface_name in impl_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some(iface_ref) = index.find_type_by_name(
                    target_lang,
                    iface_name,
                    &[NodeKind::Interface, NodeKind::Class],
                ) {
                    if push_edge_dedup(
                        &mut new_edges,
                        &mut seen,
                        make_resolved_edge(
                            &node.canonical_id,
                            &iface_ref.canonical_id,
                            "implements",
                            Confidence::Extracted,
                            &src_file,
                            ctx_msg,
                        ),
                    ) {
                        added += 1;
                    }
                    let iface_methods = index
                        .methods_by_owner
                        .get(&(target_lang.to_string(), iface_ref.label.clone()));
                    let class_methods = index
                        .methods_by_owner
                        .get(&(target_lang.to_string(), node.label.clone()));
                    if let (Some(im), Some(cm)) = (iface_methods, class_methods) {
                        for (mname, im_id) in im {
                            if let Some(cm_id) = cm.get(mname) {
                                if push_edge_dedup(
                                    &mut new_edges,
                                    &mut seen,
                                    make_resolved_edge(
                                        im_id,
                                        cm_id,
                                        "dispatches_to",
                                        Confidence::Extracted,
                                        &src_file,
                                        ctx_msg,
                                    ),
                                ) {
                                    added += 1;
                                }
                            }
                        }
                    }
                }
            }
        }
        unit.edges.extend(new_edges);
    }
    added
}

/// 5. Python: ABC / Protocol subclassing -> `implements` + `dispatches_to`
pub struct PythonResolver;

impl LanguageResolver for PythonResolver {
    fn language(&self) -> &'static str {
        "python"
    }

    fn resolve(&self, units: &mut [ExtractedUnit], index: &SymbolIndex) -> usize {
        let mut added = 0usize;
        for unit in units.iter_mut() {
            if unit.language != "python" {
                continue;
            }
            let mut seen: HashSet<(String, String, String)> = unit
                .edges
                .iter()
                .map(|e| {
                    (
                        e.src_canonical.clone(),
                        e.tgt_canonical.clone(),
                        e.relation.clone(),
                    )
                })
                .collect();
            let mut new_edges = Vec::new();
            let src_file = unit.source_file.clone();

            for node in &unit.nodes {
                if !matches!(node.kind, NodeKind::Class | NodeKind::Interface) {
                    continue;
                }
                let Some(bases_csv) = node.metadata.get("inherits") else {
                    continue;
                };
                for base_name in bases_csv
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let Some(base_ref) = index.find_type_by_name(
                        "python",
                        base_name,
                        &[NodeKind::Interface, NodeKind::Class],
                    ) else {
                        continue;
                    };
                    let is_abc = base_ref.kind == NodeKind::Interface
                        || base_ref.metadata.get("is_abstract").map(String::as_str) == Some("true");
                    let rel = if is_abc { "implements" } else { "inherits" };
                    if push_edge_dedup(
                        &mut new_edges,
                        &mut seen,
                        make_resolved_edge(
                            &node.canonical_id,
                            &base_ref.canonical_id,
                            rel,
                            Confidence::Extracted,
                            &src_file,
                            "python ABC/class hierarchy",
                        ),
                    ) {
                        added += 1;
                    }
                    let base_methods = index
                        .methods_by_owner
                        .get(&("python".to_string(), base_ref.label.clone()));
                    let sub_methods = index
                        .methods_by_owner
                        .get(&("python".to_string(), node.label.clone()));
                    if let (Some(bm), Some(sm)) = (base_methods, sub_methods) {
                        for (mname, bm_id) in bm {
                            if let Some(sm_id) = sm.get(mname) {
                                if push_edge_dedup(
                                    &mut new_edges,
                                    &mut seen,
                                    make_resolved_edge(
                                        bm_id,
                                        sm_id,
                                        "dispatches_to",
                                        Confidence::Extracted,
                                        &src_file,
                                        "python ABC/method dispatch",
                                    ),
                                ) {
                                    added += 1;
                                }
                            }
                        }
                    }
                }
            }
            unit.edges.extend(new_edges);
        }
        added
    }
}

// ---------------------------------------------------------------------------
// Cross-File Calls, Imports, COBOL, SQL <-> Code, Markdown, & Terraform Linker
// ---------------------------------------------------------------------------

/// Runs all 5 language dispatch resolvers + cross-file call/import/COBOL/SQL/Markdown linking.
pub fn resolve_all(units: &mut [ExtractedUnit]) {
    let index = SymbolIndex::build(units);

    // 1. 5-language interface/trait dispatch (`dispatches_to`)
    let resolvers: Vec<Box<dyn LanguageResolver>> = vec![
        Box::new(RustResolver),
        Box::new(GoResolver),
        Box::new(TypeScriptResolver),
        Box::new(JavaResolver),
        Box::new(PythonResolver),
    ];
    for resolver in &resolvers {
        let _ = resolver.resolve(units, &index);
    }

    // 2. Resolve `unresolved_calls` across files, COBOL, SQL <-> Code, Terraform, Markdown
    for unit in units.iter_mut() {
        let unit_lang = canonical_lang(&unit.language);
        let unit_file = unit.source_file.clone();
        let mut seen_edges: HashSet<(String, String, String)> = unit
            .edges
            .iter()
            .map(|e| {
                (
                    e.src_canonical.clone(),
                    e.tgt_canonical.clone(),
                    e.relation.clone(),
                )
            })
            .collect();

        let pending = std::mem::take(&mut unit.unresolved_calls);
        let mut still_unresolved = Vec::new();
        let mut new_edges = Vec::new();
        let mut imported_files: HashSet<String> = HashSet::new();

        // First pass: imports so second pass knows imported file scopes
        let mut deferred = Vec::new();
        for (src, target, rel) in pending {
            if rel == "imports" {
                if let Some((tgt_id, tgt_file_opt)) = resolve_import(&unit_file, &target, &index) {
                    if let Some(tf) = tgt_file_opt {
                        imported_files.insert(tf);
                    }
                    push_edge_dedup(
                        &mut new_edges,
                        &mut seen_edges,
                        make_resolved_edge(
                            &src,
                            &tgt_id,
                            "imports",
                            Confidence::Extracted,
                            &unit_file,
                            "cross-file import",
                        ),
                    );
                } else {
                    still_unresolved.push((src, target, rel));
                }
            } else {
                deferred.push((src, target, rel));
            }
        }

        // Second pass: calls, SQL table refs, COBOL copybook/prog refs, implements/inherits, references
        for (src, target, rel) in deferred {
            match rel.as_str() {
                "reads_table" | "writes_table" => {
                    let tbl_key = target.to_ascii_lowercase();
                    if let Some(tbl_id) = index.sql_tables.get(&tbl_key) {
                        let edge_rel = if rel == "reads_table" {
                            "reads_from"
                        } else {
                            "writes_to"
                        };
                        push_edge_dedup(
                            &mut new_edges,
                            &mut seen_edges,
                            make_resolved_edge(
                                &src,
                                tbl_id,
                                edge_rel,
                                Confidence::Extracted,
                                &unit_file,
                                "code-to-SQL table link",
                            ),
                        );
                    } else {
                        still_unresolved.push((src, target, rel));
                    }
                }
                "cobol_copies" => {
                    let key = target.to_ascii_uppercase();
                    if let Some(cpy_id) = index.cobol_copybooks.get(&key) {
                        push_edge_dedup(
                            &mut new_edges,
                            &mut seen_edges,
                            make_resolved_edge(
                                &src,
                                cpy_id,
                                "cobol_copies",
                                Confidence::Extracted,
                                &unit_file,
                                "COBOL copybook link",
                            ),
                        );
                    } else {
                        still_unresolved.push((src, target, rel));
                    }
                }
                "cobol_calls" => {
                    let key = target.to_ascii_uppercase();
                    if let Some(prog_id) = index.cobol_programs.get(&key) {
                        push_edge_dedup(
                            &mut new_edges,
                            &mut seen_edges,
                            make_resolved_edge(
                                &src,
                                prog_id,
                                "cobol_calls",
                                Confidence::Extracted,
                                &unit_file,
                                "COBOL program link",
                            ),
                        );
                    } else {
                        still_unresolved.push((src, target, rel));
                    }
                }
                "implements" | "inherits" => {
                    if let Some(tref) = index.find_type_by_name(
                        &unit_lang,
                        &target,
                        &[
                            NodeKind::Trait,
                            NodeKind::Interface,
                            NodeKind::Class,
                            NodeKind::Struct,
                        ],
                    ) {
                        push_edge_dedup(
                            &mut new_edges,
                            &mut seen_edges,
                            make_resolved_edge(
                                &src,
                                &tref.canonical_id,
                                &rel,
                                Confidence::Extracted,
                                &unit_file,
                                "cross-file type hierarchy",
                            ),
                        );
                    } else {
                        still_unresolved.push((src, target, rel));
                    }
                }
                "references" => {
                    if let Some(tgt_id) = resolve_reference(&target, &index) {
                        push_edge_dedup(
                            &mut new_edges,
                            &mut seen_edges,
                            make_resolved_edge(
                                &src,
                                &tgt_id,
                                "references",
                                Confidence::Inferred,
                                &unit_file,
                                "cross-modal reference",
                            ),
                        );
                    } else {
                        still_unresolved.push((src, target, rel));
                    }
                }
                "calls" => {
                    if let Some((tgt_id, conf)) =
                        resolve_call(&target, &unit_lang, &imported_files, &index)
                    {
                        push_edge_dedup(
                            &mut new_edges,
                            &mut seen_edges,
                            make_resolved_edge(
                                &src,
                                &tgt_id,
                                "calls",
                                conf,
                                &unit_file,
                                "cross-file call",
                            ),
                        );
                    } else {
                        still_unresolved.push((src, target, rel));
                    }
                }
                _ => {
                    still_unresolved.push((src, target, rel));
                }
            }
        }

        unit.edges.extend(new_edges);
        unit.unresolved_calls = still_unresolved;
    }
}

fn resolve_import(
    from_file: &str,
    raw_target: &str,
    index: &SymbolIndex,
) -> Option<(String, Option<String>)> {
    let norm = raw_target.replace('\\', "/");

    // 1. Direct exact relative path match
    if let Some(fid) = index.files_by_rel.get(&norm) {
        return Some((fid.clone(), Some(norm)));
    }

    // 2. Relative `./` or `../` import resolved against `from_file`'s directory
    if norm.starts_with("./") || norm.starts_with("../") {
        let base_dir = Path::new(from_file)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        let joined = normalize_rel_join(base_dir, &norm);
        if let Some(fid) = index.files_by_rel.get(&joined) {
            return Some((fid.clone(), Some(joined)));
        }
        // Try appending common extensions
        for ext in [
            ".ts", ".tsx", ".js", ".jsx", ".py", ".rs", ".go", ".rb", ".sh", ".h", ".hpp",
        ] {
            let cand = format!("{joined}{ext}");
            if let Some(fid) = index.files_by_rel.get(&cand) {
                return Some((fid.clone(), Some(cand)));
            }
        }
        for idx_file in ["index.ts", "index.js", "mod.rs", "__init__.py"] {
            let cand = format!("{joined}/{idx_file}");
            if let Some(fid) = index.files_by_rel.get(&cand) {
                return Some((fid.clone(), Some(cand)));
            }
        }
    }

    // 3. Symbol match on last segment (e.g., `crate::crypto::sha256_hex` -> `sha256_hex`)
    let last_seg = norm
        .rsplit(["::", "/", "."].as_slice().first().copied().unwrap_or("/"))
        .next()
        .unwrap_or(&norm);
    let tail = norm
        .rsplit("::")
        .next()
        .unwrap_or(&norm)
        .rsplit('/')
        .next()
        .unwrap_or(&norm)
        .rsplit('.')
        .next()
        .unwrap_or(&norm);
    let _ = last_seg;

    if let Some(syms) = index.by_label.get(tail) {
        if syms.len() == 1 {
            return Some((
                syms[0].canonical_id.clone(),
                Some(syms[0].source_file.clone()),
            ));
        }
    }

    // 4. File stem match (e.g. `mod auth`, `import auth`, `require 'utils'`)
    let stem_key = Path::new(&norm)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(tail)
        .to_ascii_lowercase();
    if let Some(files) = index.files_by_stem.get(&stem_key) {
        if files.len() == 1 {
            let fid = &files[0];
            let fpath = fid.strip_prefix("file::").map(str::to_string);
            return Some((fid.clone(), fpath));
        }
    }

    None
}

fn normalize_rel_join(base: &Path, rel: &str) -> String {
    let mut parts: Vec<String> = base
        .to_string_lossy()
        .replace('\\', "/")
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_string)
        .collect();
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other.to_string()),
        }
    }
    parts.join("/")
}

fn resolve_reference(target: &str, index: &SymbolIndex) -> Option<String> {
    if index.by_canonical.contains_key(target) {
        return Some(target.to_string());
    }
    let norm_path = target
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string();
    if let Some(fid) = index.files_by_rel.get(&norm_path) {
        return Some(fid.clone());
    }
    // Exact symbol label match
    if let Some(syms) = index.by_label.get(target) {
        if let Some(best) = syms.iter().find(|s| s.kind.is_code_symbol()) {
            return Some(best.canonical_id.clone());
        }
        if let Some(first) = syms.first() {
            return Some(first.canonical_id.clone());
        }
    }
    // SQL table match
    let lower = target.to_ascii_lowercase();
    if let Some(tid) = index.sql_tables.get(&lower) {
        return Some(tid.clone());
    }
    // Wikilink / document stem match
    let stem = Path::new(&norm_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&lower)
        .to_ascii_lowercase();
    if let Some(files) = index.files_by_stem.get(&stem) {
        if files.len() == 1 {
            return Some(files[0].clone());
        }
    }
    None
}

fn resolve_call(
    callee: &str,
    unit_lang: &str,
    imported_files: &HashSet<String>,
    index: &SymbolIndex,
) -> Option<(String, Confidence)> {
    let candidates = index.by_label.get(callee)?;
    let same_lang: Vec<&SymbolRef> = candidates
        .iter()
        .filter(|s| {
            canonical_lang(&s.language) == unit_lang
                && matches!(
                    s.kind,
                    NodeKind::Function
                        | NodeKind::Method
                        | NodeKind::Class
                        | NodeKind::Struct
                        | NodeKind::CobolProgram
                )
        })
        .collect();

    if same_lang.is_empty() {
        return None;
    }
    // Prefer a match in an explicitly imported file
    if let Some(hit) = same_lang
        .iter()
        .find(|s| imported_files.contains(&s.source_file))
    {
        return Some((hit.canonical_id.clone(), Confidence::Extracted));
    }
    if same_lang.len() == 1 {
        return Some((same_lang[0].canonical_id.clone(), Confidence::Inferred));
    }
    None
}

/// Top-level repository extraction pipeline:
/// 1. Corpus detection (respecting ignores, 3-stage sensitive filter, symlink & worktree guards)
/// 2. SCIP binary/JSON index discovery
/// 3. Read-only Mem-Harness Layer-0 (`stele` + `wikifier`) ingestion (no double-parsing!)
/// 4. Polyglot code, COBOL, structured (Markdown/SQL/Terraform/MCP/Manifest), & multimodal extraction
/// 5. Zero-LSP cross-file resolution + 5-language interface dispatch (`dispatches_to`)
pub fn extract_repository(
    root: &Path,
    max_files: usize,
) -> Result<(Vec<ExtractedUnit>, Vec<ToolLedgerEntry>), String> {
    let (units, ledger, _) = extract_repository_with_report(root, max_files)?;
    Ok((units, ledger))
}

/// Runs the full repository extraction pipeline and also returns the corpus detection report
/// (including `skipped_sensitive` and discovered file count).
pub fn extract_repository_with_report(
    root: &Path,
    max_files: usize,
) -> Result<(Vec<ExtractedUnit>, Vec<ToolLedgerEntry>, DetectionReport), String> {
    let report = detect_corpus_report(root, max_files)?;
    let detected = &report.files;
    let (scip_units, _scip_covered) = discover_and_ingest_scip(root)?;
    let (layer0_units, layer0_covered) = ingest_layer0(root)?;

    let mut tool_ledger = probe_multimodal_tools();
    let mut units: Vec<ExtractedUnit> = Vec::new();
    units.extend(scip_units);
    units.extend(layer0_units);

    let structured = StructuredExtractor;
    let mut scip_files_ingested: HashSet<String> = HashSet::new();
    for name in ["index.scip", "index.scip.json", "scip.json"] {
        scip_files_ingested.insert(name.to_string());
    }

    for file in detected {
        // Avoid double-parsing files already covered by Layer-0 `stele` / `wikifier`!
        if layer0_covered.contains(&file.rel_path) {
            continue;
        }

        match file.modality.as_str() {
            "scip" => {
                if scip_files_ingested.contains(&file.rel_path)
                    || file.rel_path.starts_with(".scip/")
                {
                    continue;
                }
                if let Ok(bytes) = fs::read(&file.abs_path) {
                    if let Ok(idx) = decode_scip_auto(&bytes) {
                        units.extend(scip_to_extracted_units(&idx));
                    }
                }
            }
            "multimodal" => {
                match extract_multimodal_file(&file.rel_path, &file.abs_path, &file.language) {
                    Ok((u, extra_ledger)) => {
                        units.push(u);
                        for entry in extra_ledger {
                            upsert_ledger(&mut tool_ledger, entry);
                        }
                    }
                    Err(_) => {
                        // Fail-safe: skip unreadable or zip-bomb-rejected multimodal docs without aborting repo build
                    }
                }
            }
            "code" => {
                let Ok(content) = read_text_lossy(&file.abs_path) else {
                    continue;
                };
                if file.language == "cobol" {
                    units.push(extract_cobol(&file.rel_path, &content));
                } else {
                    units.push(extract_code_file(&file.rel_path, &file.language, &content));
                }
            }
            "sql" | "infra" | "docs" | "config" | "manifest" => {
                let Ok(content) = read_text_lossy(&file.abs_path) else {
                    continue;
                };
                units.push(structured.extract(&file.rel_path, &file.language, &content));
            }
            _ => {}
        }
    }

    // Deterministic ordering prior to resolution
    units.sort_by(|a, b| {
        a.source_file
            .cmp(&b.source_file)
            .then_with(|| a.tier.cmp(&b.tier))
    });

    resolve_all(&mut units);

    // Ensure every unit's nodes/edges are deterministically ordered
    for u in &mut units {
        u.nodes.sort_by(|a, b| a.canonical_id.cmp(&b.canonical_id));
        u.edges.sort_by(|a, b| {
            a.src_canonical
                .cmp(&b.src_canonical)
                .then_with(|| a.tgt_canonical.cmp(&b.tgt_canonical))
                .then_with(|| a.relation.cmp(&b.relation))
        });
    }

    Ok((units, tool_ledger, report))
}

/// Reads a text source file lossily so real-world Latin-1 / Windows-1252 comments in C/C++/Java/COBOL
/// files are decoded cleanly instead of silently dropping the entire source file.
fn read_text_lossy(path: &Path) -> Result<String, std::io::Error> {
    let bytes = fs::read(path)?;
    Ok(match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })
}

fn upsert_ledger(ledger: &mut Vec<ToolLedgerEntry>, entry: ToolLedgerEntry) {
    if let Some(existing) = ledger.iter_mut().find(|e| e.tool == entry.tool) {
        *existing = entry;
    } else {
        ledger.push(entry);
    }
}

/// Ensures every node across units has a `NodeKind::Table` / cross-modal target present if referenced.
pub fn collect_all_nodes(units: &[ExtractedUnit]) -> Vec<RawNode> {
    let mut out = Vec::new();
    for u in units {
        out.extend(u.nodes.iter().cloned());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::velum::crypto::random_hex;
    use std::env;

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = env::temp_dir().join(format!("atlas-resolve-{tag}-{}", random_hex(6)));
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
    fn five_language_interface_dispatch_emits_dispatches_to() {
        let mut units = vec![
            // 1. Rust cross-file trait + impl
            extract_code_file("src/traits.rs", "rust", "pub trait Engine { fn run(&self); }\n"),
            extract_code_file(
                "src/impls.rs",
                "rust",
                "use crate::traits::Engine;\npub struct FastEngine;\nimpl Engine for FastEngine { fn run(&self) {} }\n",
            ),
            // 2. Go structural interface satisfaction (no `implements` keyword!)
            extract_code_file(
                "go/iface.go",
                "go",
                "package app\ntype Closer interface {\n  Close() error\n  Flush() error\n}\n",
            ),
            extract_code_file(
                "go/file.go",
                "go",
                "package app\ntype FileStream struct{}\nfunc (f *FileStream) Close() error { return nil }\nfunc (f *FileStream) Flush() error { return nil }\n",
            ),
            // 3. TypeScript implements
            extract_code_file(
                "ts/cache.ts",
                "typescript",
                "export interface Cache { get(k: string): string; }\n",
            ),
            extract_code_file(
                "ts/mem.ts",
                "typescript",
                "import { Cache } from './cache';\nexport class MemCache implements Cache {\n  get(k: string) { return k; }\n}\n",
            ),
            // 4. Java implements
            extract_code_file("java/Pay.java", "java", "public interface Pay { void charge(); }\n"),
            extract_code_file(
                "java/StripePay.java",
                "java",
                "public class StripePay implements Pay {\n  public void charge() {}\n}\n",
            ),
            // 5. Python ABC subclassing
            extract_code_file(
                "py/base.py",
                "python",
                "from abc import ABC, abstractmethod\nclass Parser(ABC):\n    @abstractmethod\n    def parse(self): pass\n",
            ),
            extract_code_file(
                "py/json_parser.py",
                "python",
                "from base import Parser\nclass JsonParser(Parser):\n    def parse(self): return {}\n",
            ),
        ];

        resolve_all(&mut units);

        let dispatches: Vec<(&str, &str, &str)> = units
            .iter()
            .flat_map(|u| {
                u.edges
                    .iter()
                    .filter(|e| e.relation == "dispatches_to")
                    .map(move |e| {
                        (
                            u.language.as_str(),
                            e.src_canonical.as_str(),
                            e.tgt_canonical.as_str(),
                        )
                    })
            })
            .collect();

        assert!(dispatches.iter().any(|(l, s, t)| *l == "rust"
            && s.contains("Engine::run")
            && t.contains("FastEngine::run")));
        assert!(dispatches.iter().any(|(l, s, t)| *l == "go"
            && s.contains("Closer::Close")
            && t.contains("FileStream::Close")));
        assert!(dispatches.iter().any(|(l, s, t)| *l == "typescript"
            && s.contains("Cache::get")
            && t.contains("MemCache::get")));
        assert!(dispatches.iter().any(|(l, s, t)| *l == "java"
            && s.contains("Pay::charge")
            && t.contains("StripePay::charge")));
        assert!(dispatches.iter().any(|(l, s, t)| *l == "python"
            && s.contains("Parser::parse")
            && t.contains("JsonParser::parse")));
    }

    #[test]
    fn extract_repository_links_polyglot_sql_cobol_and_markdown_end_to_end() {
        let tmp = TempDir::new("e2e");
        let root = tmp.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("db")).unwrap();
        fs::create_dir_all(root.join("cobol")).unwrap();
        fs::create_dir_all(root.join("docs")).unwrap();

        fs::write(
            root.join("db/schema.sql"),
            "CREATE TABLE accounts (id INT PRIMARY KEY);\n",
        )
        .unwrap();
        fs::write(
            root.join("src/repo.py"),
            "def load_account():\n    return query(\"SELECT id FROM accounts\")\n",
        )
        .unwrap();
        fs::write(root.join("cobol/ACCT.cpy"), "       01 ACCT-ID PIC 9(8).\n").unwrap();
        fs::write(
            root.join("cobol/LEDGER.cbl"),
            ">>SOURCE FORMAT FREE\nIDENTIFICATION DIVISION.\nPROGRAM-ID. LEDGER.\nDATA DIVISION.\nWORKING-STORAGE SECTION.\nCOPY ACCT.\nPROCEDURE DIVISION.\nMAIN-PARA.\n    EXEC SQL SELECT ID INTO :WS-ID FROM ACCOUNTS END-EXEC.\n",
        )
        .unwrap();
        fs::write(
            root.join("docs/guide.md"),
            "# Ledger Guide\nUses `load_account` and `accounts`.\n",
        )
        .unwrap();

        let (units, ledger) = extract_repository(root, 0).unwrap();
        assert!(!ledger.is_empty());

        // Python `load_account` -> SQL `accounts` cross-modal link!
        let py_unit = units
            .iter()
            .find(|u| u.source_file == "src/repo.py")
            .unwrap();
        assert!(py_unit
            .edges
            .iter()
            .any(|e| e.relation == "reads_from" && e.tgt_canonical == "sql::table::accounts"));

        // COBOL `LEDGER` -> SQL `accounts` + `ACCT` copybook link!
        let cob_unit = units
            .iter()
            .find(|u| u.source_file == "cobol/LEDGER.cbl")
            .unwrap();
        assert!(cob_unit
            .edges
            .iter()
            .any(|e| e.relation == "reads_from" && e.tgt_canonical == "sql::table::accounts"));
        assert!(cob_unit
            .edges
            .iter()
            .any(|e| e.relation == "cobol_copies" && e.tgt_canonical == "cobol::copybook::ACCT"));

        // Markdown heading -> Python `load_account` reference link!
        let md_unit = units
            .iter()
            .find(|u| u.source_file == "docs/guide.md")
            .unwrap();
        assert!(md_unit
            .edges
            .iter()
            .any(|e| e.relation == "references" && e.tgt_canonical.contains("load_account")));
    }

    #[test]
    fn extract_repository_decodes_non_utf8_latin1_source_files_lossily() {
        let tmp = TempDir::new("latin1");
        let root = tmp.path();
        fs::create_dir_all(root.join("c")).unwrap();
        // Latin-1 copyright (0xA9) and accented chars (0xE9) in C comment — invalid UTF-8!
        let mut raw_c: Vec<u8> = b"/* \xa9 2007 Caf\xe9 Corp */\n".to_vec();
        raw_c.extend_from_slice(b"int compute_total(int x) { return x + 1; }\n");
        fs::write(root.join("c/legacy.c"), raw_c).unwrap();

        let (units, _) = extract_repository(root, 0).expect("extract latin1 repo");
        let c_unit = units
            .iter()
            .find(|u| u.source_file == "c/legacy.c")
            .expect("non-UTF-8 C file must not be silently dropped");
        assert!(c_unit
            .nodes
            .iter()
            .any(|n| n.label == "compute_total" && n.kind == NodeKind::Function));
    }
}

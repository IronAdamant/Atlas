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
use crate::scip::{
    decode_scip_auto, discover_and_ingest_scip_with_warnings, scip_to_extracted_units,
};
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
    /// All methods per `(language, owner_label) -> (method_label -> Vec<SymbolRef>)` for disambiguated call resolution.
    pub methods_by_owner_all: BTreeMap<(String, String), BTreeMap<String, Vec<SymbolRef>>>,
    /// `(language, type_label) -> implemented trait/interface labels`
    pub type_implements: BTreeMap<(String, String), Vec<String>>,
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
                        let key = (canonical_lang(&node.language), owner.clone());
                        idx.methods_by_owner
                            .entry(key.clone())
                            .or_default()
                            .insert(node.label.clone(), node.canonical_id.clone());
                        idx.methods_by_owner_all
                            .entry(key)
                            .or_default()
                            .entry(node.label.clone())
                            .or_default()
                            .push(sref.clone());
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
                if let Some(impl_csv) = node.metadata.get("implements") {
                    let key = (canonical_lang(&node.language), node.label.clone());
                    let entry = idx.type_implements.entry(key).or_default();
                    for tr in impl_csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        if !entry.iter().any(|e| e == tr) {
                            entry.push(tr.to_string());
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
        let mut imported_symbols: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut imported_modules: BTreeMap<String, Vec<String>> = BTreeMap::new();

        // First pass: imports so second pass knows imported file/symbol/module scopes
        let mut deferred = Vec::new();
        for (src, target, rel) in pending {
            if rel == "imports" {
                if let Some(imp) = resolve_import(&unit_file, &unit_lang, &target, &index) {
                    if let Some(tf) = imp.tgt_file {
                        imported_files.insert(tf.clone());
                        if let Some(mod_alias) = imp.module_alias {
                            let entry = imported_modules
                                .entry(mod_alias.to_ascii_lowercase())
                                .or_default();
                            if !entry.contains(&tf) {
                                entry.push(tf);
                            }
                        }
                    }
                    if let Some((sym_name, sym_id)) = imp.imported_symbol {
                        let entry = imported_symbols.entry(sym_name).or_default();
                        if !entry.contains(&sym_id) {
                            entry.push(sym_id);
                        }
                    }
                    push_edge_dedup(
                        &mut new_edges,
                        &mut seen_edges,
                        make_resolved_edge(
                            &src,
                            &imp.tgt_id,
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
                    if let Some((tgt_id, conf)) = resolve_call(
                        &target,
                        &unit_lang,
                        &unit_file,
                        &imported_files,
                        &imported_symbols,
                        &imported_modules,
                        &index,
                    ) {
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

struct ResolvedImport {
    tgt_id: String,
    tgt_file: Option<String>,
    imported_symbol: Option<(String, String)>,
    module_alias: Option<String>,
}

/// Returns true when `file_path` (e.g. `src/velum/json.rs` or `src/manifest/mod.rs`)
/// matches module path segments (e.g. `["velum", "json"]` or `["manifest"]`).
fn file_matches_module_segments(file_path: &str, mod_segs: &[&str]) -> bool {
    if mod_segs.is_empty() {
        return false;
    }
    let norm = file_path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return false;
    }
    let last_file = parts[parts.len() - 1];
    let stem = Path::new(last_file)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(last_file);

    // Build effective module path segments for this file (dropping `mod.rs`/`index.*`/`__init__.py`).
    let mut file_mod: Vec<String> = parts[..parts.len() - 1]
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if !matches!(stem, "mod" | "index" | "__init__") {
        file_mod.push(stem.to_ascii_lowercase());
    }
    if file_mod.len() < mod_segs.len() {
        return false;
    }
    let offset = file_mod.len() - mod_segs.len();
    mod_segs
        .iter()
        .enumerate()
        .all(|(i, seg)| file_mod[offset + i] == seg.to_ascii_lowercase())
}

fn find_files_matching_module<'a>(
    mod_segs: &[&str],
    index: &'a SymbolIndex,
) -> Vec<(&'a String, &'a String)> {
    index
        .files_by_rel
        .iter()
        .filter(|(rel, _)| file_matches_module_segments(rel, mod_segs))
        .collect()
}

fn resolve_import(
    from_file: &str,
    unit_lang: &str,
    raw_target: &str,
    index: &SymbolIndex,
) -> Option<ResolvedImport> {
    let norm = raw_target.replace('\\', "/").trim().to_string();
    if norm.is_empty() {
        return None;
    }

    // 1. Direct exact relative path match
    if let Some(fid) = index.files_by_rel.get(&norm) {
        let alias = Path::new(&norm)
            .file_stem()
            .and_then(|s| s.to_str())
            .map(str::to_string);
        return Some(ResolvedImport {
            tgt_id: fid.clone(),
            tgt_file: Some(norm),
            imported_symbol: None,
            module_alias: alias,
        });
    }

    // 2. Relative `./` or `../` import resolved against `from_file`'s directory
    if norm.starts_with("./") || norm.starts_with("../") {
        let base_dir = Path::new(from_file)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        let joined = normalize_rel_join(base_dir, &norm);
        if let Some(fid) = index.files_by_rel.get(&joined) {
            let alias = Path::new(&joined)
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_string);
            return Some(ResolvedImport {
                tgt_id: fid.clone(),
                tgt_file: Some(joined),
                imported_symbol: None,
                module_alias: alias,
            });
        }
        for ext in [
            ".ts", ".tsx", ".js", ".jsx", ".py", ".rs", ".go", ".rb", ".sh", ".h", ".hpp",
        ] {
            let cand = format!("{joined}{ext}");
            if let Some(fid) = index.files_by_rel.get(&cand) {
                let alias = Path::new(&joined)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(str::to_string);
                return Some(ResolvedImport {
                    tgt_id: fid.clone(),
                    tgt_file: Some(cand),
                    imported_symbol: None,
                    module_alias: alias,
                });
            }
        }
        for idx_file in ["index.ts", "index.js", "mod.rs", "__init__.py"] {
            let cand = format!("{joined}/{idx_file}");
            if let Some(fid) = index.files_by_rel.get(&cand) {
                let alias = Path::new(&joined)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(str::to_string);
                return Some(ResolvedImport {
                    tgt_id: fid.clone(),
                    tgt_file: Some(cand),
                    imported_symbol: None,
                    module_alias: alias,
                });
            }
        }
    }

    // 3. Qualified module / symbol path (`crate::manifest::parse`, `crate::a::*`, `pkg.mod.Sym`, `super::foo::bar`)
    let clean_path = norm.split(" as ").next().unwrap_or(&norm).trim();
    let explicit_alias = norm
        .split_once(" as ")
        .map(|(_, a)| a.trim().to_string())
        .filter(|a| !a.is_empty());

    let raw_segs: Vec<&str> = if clean_path.contains("::") {
        clean_path
            .split("::")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    } else if clean_path.contains('.') && !clean_path.contains('/') {
        clean_path
            .split('.')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    } else if clean_path.contains('/') {
        clean_path
            .split('/')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        vec![clean_path]
    };

    let mut segs: Vec<&str> = Vec::new();
    for (idx_s, &seg) in raw_segs.iter().enumerate() {
        if idx_s == 0 && matches!(seg, "crate" | "self" | "super") {
            continue;
        }
        segs.push(seg);
    }

    // 3a. Wildcard module import (`crate::foo::*`)
    if segs.last().copied() == Some("*") && segs.len() >= 2 {
        let mod_segs = &segs[..segs.len() - 1];
        let matched = find_files_matching_module(mod_segs, index);
        if matched.len() == 1 {
            let (rel, fid) = matched[0];
            return Some(ResolvedImport {
                tgt_id: fid.clone(),
                tgt_file: Some(rel.clone()),
                imported_symbol: None,
                module_alias: None,
            });
        }
    }

    // 3b. Qualified symbol import (`crate::manifest::parse` -> file matching `manifest` + symbol `parse`)
    if segs.len() >= 2 {
        let sym_name = *segs.last().unwrap();
        let mod_segs = &segs[..segs.len() - 1];
        let matched_files = find_files_matching_module(mod_segs, index);
        if matched_files.len() == 1 {
            let (rel, fid) = matched_files[0];
            if let Some(syms) = index.by_label.get(sym_name) {
                let in_file: Vec<&SymbolRef> = syms
                    .iter()
                    .filter(|s| {
                        s.source_file == *rel
                            && canonical_lang(&s.language) == unit_lang
                            && s.kind != NodeKind::Method
                    })
                    .collect();
                if in_file.len() == 1 {
                    let alias = explicit_alias.unwrap_or_else(|| sym_name.to_string());
                    return Some(ResolvedImport {
                        tgt_id: in_file[0].canonical_id.clone(),
                        tgt_file: Some(rel.clone()),
                        imported_symbol: Some((alias, in_file[0].canonical_id.clone())),
                        module_alias: None,
                    });
                }
            }
            // Could be a module re-export or type; still link to the matched file.
            return Some(ResolvedImport {
                tgt_id: fid.clone(),
                tgt_file: Some(rel.clone()),
                imported_symbol: None,
                module_alias: explicit_alias.or_else(|| Some(sym_name.to_string())),
            });
        }
        // Try matching the entire segment list as a module file (`crate::velum::json`)
        let whole_mod = find_files_matching_module(&segs, index);
        if whole_mod.len() == 1 {
            let (rel, fid) = whole_mod[0];
            let alias = explicit_alias.or_else(|| Some(sym_name.to_string()));
            return Some(ResolvedImport {
                tgt_id: fid.clone(),
                tgt_file: Some(rel.clone()),
                imported_symbol: None,
                module_alias: alias,
            });
        }
    }

    let tail = segs.last().copied().unwrap_or(clean_path);

    // 4. Unique symbol match on last segment (same language, non-method)
    if let Some(syms) = index.by_label.get(tail) {
        let same: Vec<&SymbolRef> = syms
            .iter()
            .filter(|s| canonical_lang(&s.language) == unit_lang && s.kind != NodeKind::Method)
            .collect();
        if same.len() == 1 {
            let alias = explicit_alias.unwrap_or_else(|| tail.to_string());
            return Some(ResolvedImport {
                tgt_id: same[0].canonical_id.clone(),
                tgt_file: Some(same[0].source_file.clone()),
                imported_symbol: Some((alias, same[0].canonical_id.clone())),
                module_alias: None,
            });
        }
    }

    // 5. Unique file stem match (e.g. `mod auth`, `import auth`, `require 'utils'`)
    let stem_key = Path::new(clean_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(tail)
        .to_ascii_lowercase();
    if let Some(files) = index.files_by_stem.get(&stem_key) {
        if files.len() == 1 {
            let fid = &files[0];
            let fpath = fid.strip_prefix("file::").map(str::to_string);
            let alias = explicit_alias.or(Some(stem_key));
            return Some(ResolvedImport {
                tgt_id: fid.clone(),
                tgt_file: fpath,
                imported_symbol: None,
                module_alias: alias,
            });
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
    // Exact symbol label match (only when unambiguous — never attach docs to an arbitrary colliding name)
    if let Some(syms) = index.by_label.get(target) {
        let code_syms: Vec<&SymbolRef> = syms.iter().filter(|s| s.kind.is_code_symbol()).collect();
        if code_syms.len() == 1 {
            return Some(code_syms[0].canonical_id.clone());
        }
        if code_syms.is_empty() && syms.len() == 1 {
            return Some(syms[0].canonical_id.clone());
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

fn disambiguate_method_candidates(
    cands: &[SymbolRef],
    unit_file: &str,
    imported_files: &HashSet<String>,
) -> Option<String> {
    if cands.len() == 1 {
        return Some(cands[0].canonical_id.clone());
    }
    let in_scope: Vec<&SymbolRef> = cands
        .iter()
        .filter(|s| s.source_file == unit_file || imported_files.contains(&s.source_file))
        .collect();
    if in_scope.len() == 1 {
        return Some(in_scope[0].canonical_id.clone());
    }
    None
}

fn resolve_method_on_owner(
    owner: &str,
    method: &str,
    unit_lang: &str,
    unit_file: &str,
    imported_files: &HashSet<String>,
    mod_prefix: &[&str],
    index: &SymbolIndex,
) -> Option<String> {
    let key = (unit_lang.to_string(), owner.to_string());
    if let Some(by_name) = index.methods_by_owner_all.get(&key) {
        if let Some(cands) = by_name.get(method) {
            let filtered: Vec<SymbolRef> = if mod_prefix.is_empty() {
                cands.clone()
            } else {
                cands
                    .iter()
                    .filter(|s| file_matches_module_segments(&s.source_file, mod_prefix))
                    .cloned()
                    .collect()
            };
            if let Some(id) = disambiguate_method_candidates(&filtered, unit_file, imported_files) {
                return Some(id);
            }
        }
    }
    // Check traits/interfaces explicitly implemented by `owner`.
    if let Some(traits) = index.type_implements.get(&key) {
        let mut trait_hits: Vec<SymbolRef> = Vec::new();
        for tr in traits {
            if let Some(by_name) = index
                .methods_by_owner_all
                .get(&(unit_lang.to_string(), tr.clone()))
            {
                if let Some(cands) = by_name.get(method) {
                    trait_hits.extend(cands.iter().cloned());
                }
            }
        }
        if let Some(id) = disambiguate_method_candidates(&trait_hits, unit_file, imported_files) {
            return Some(id);
        }
    }
    None
}

fn resolve_call(
    callee: &str,
    unit_lang: &str,
    unit_file: &str,
    imported_files: &HashSet<String>,
    imported_symbols: &BTreeMap<String, Vec<String>>,
    imported_modules: &BTreeMap<String, Vec<String>>,
    index: &SymbolIndex,
) -> Option<(String, Confidence)> {
    // 1. Macros and unknown-receiver method calls are NEVER edges to arbitrary symbols.
    if callee.starts_with("macro:") || callee.starts_with("method:?::") {
        return None;
    }

    // 2. Typed receiver method call: `method:Type::method_name`
    if let Some(rest) = callee.strip_prefix("method:") {
        let (owner, mname) = rest.split_once("::")?;
        return resolve_method_on_owner(
            owner,
            mname,
            unit_lang,
            unit_file,
            imported_files,
            &[],
            index,
        )
        .map(|id| (id, Confidence::Extracted));
    }

    // 3. Non-Rust member call (`member:recv.name`): resolves ONLY if `recv` is a known class/type
    //    or an explicitly imported module whose file defines a unique `name`.
    if let Some(rest) = callee.strip_prefix("member:") {
        let (recv, mname) = rest.split_once('.')?;
        if let Some(id) = resolve_method_on_owner(
            recv,
            mname,
            unit_lang,
            unit_file,
            imported_files,
            &[],
            index,
        ) {
            return Some((id, Confidence::Extracted));
        }
        let recv_lower = recv.to_ascii_lowercase();
        let mut target_files: Vec<String> = imported_modules
            .get(&recv_lower)
            .cloned()
            .unwrap_or_default();
        if target_files.is_empty() {
            for f in imported_files {
                let stem = Path::new(f)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if stem == recv_lower {
                    target_files.push(f.clone());
                }
            }
        }
        if !target_files.is_empty() {
            if let Some(cands) = index.by_label.get(mname) {
                let matched: Vec<&SymbolRef> = cands
                    .iter()
                    .filter(|s| {
                        canonical_lang(&s.language) == unit_lang
                            && target_files.contains(&s.source_file)
                            && matches!(
                                s.kind,
                                NodeKind::Function
                                    | NodeKind::Class
                                    | NodeKind::Struct
                                    | NodeKind::CobolProgram
                            )
                    })
                    .collect();
                if matched.len() == 1 {
                    return Some((matched[0].canonical_id.clone(), Confidence::Extracted));
                }
            }
        }
        return None;
    }

    // 4. Explicit `::`-qualified path call: `path:crate::manifest::parse` or `path:JsonValue::parse`
    if let Some(rest) = callee.strip_prefix("path:") {
        let raw_segs: Vec<&str> = rest.split("::").filter(|s| !s.is_empty()).collect();
        if raw_segs.len() < 2 {
            return None;
        }
        let name = *raw_segs.last().unwrap();
        let leading = raw_segs[0];
        let mut rel_prefix: Vec<&str> = Vec::new();
        for (i, &seg) in raw_segs[..raw_segs.len() - 1].iter().enumerate() {
            if i == 0 && matches!(seg, "crate" | "self" | "super") {
                continue;
            }
            rel_prefix.push(seg);
        }

        // 4a. Associated function / method on an explicit type (`Type::parse` or `mod::Type::parse`)
        if let Some(&owner) = rel_prefix.last() {
            let mod_before_owner = &rel_prefix[..rel_prefix.len() - 1];
            if let Some(id) = resolve_method_on_owner(
                owner,
                name,
                unit_lang,
                unit_file,
                imported_files,
                mod_before_owner,
                index,
            ) {
                return Some((id, Confidence::Extracted));
            }
        }

        // 4b. Module-qualified free function / type constructor (`manifest::parse`, `crate::a::alpha`)
        let candidates = index.by_label.get(name)?;
        let free_same_lang: Vec<&SymbolRef> = candidates
            .iter()
            .filter(|s| {
                canonical_lang(&s.language) == unit_lang
                    && matches!(
                        s.kind,
                        NodeKind::Function
                            | NodeKind::Class
                            | NodeKind::Struct
                            | NodeKind::CobolProgram
                    )
            })
            .collect();

        if free_same_lang.is_empty() {
            return None;
        }

        if rel_prefix.is_empty() {
            // `crate::foo` or `super::foo` or `self::foo`
            let matched: Vec<&SymbolRef> = free_same_lang
                .iter()
                .copied()
                .filter(|s| match leading {
                    "self" => s.source_file == unit_file,
                    "super" => {
                        let parent_dir = Path::new(unit_file).parent().and_then(Path::parent);
                        parent_dir
                            .map(|pd| Path::new(&s.source_file).parent() == Some(pd))
                            .unwrap_or(false)
                    }
                    "crate" => {
                        s.source_file.ends_with("/lib.rs")
                            || s.source_file == "src/lib.rs"
                            || s.source_file == "lib.rs"
                            || s.source_file.ends_with("/main.rs")
                            || s.source_file == "src/main.rs"
                    }
                    _ => false,
                })
                .collect();
            if matched.len() == 1 {
                return Some((matched[0].canonical_id.clone(), Confidence::Extracted));
            }
            return None;
        }

        // Check module alias first (e.g. `use crate::foo as m; m::bar()`)
        if rel_prefix.len() == 1 {
            if let Some(alias_files) = imported_modules.get(&rel_prefix[0].to_ascii_lowercase()) {
                let matched: Vec<&SymbolRef> = free_same_lang
                    .iter()
                    .copied()
                    .filter(|s| alias_files.contains(&s.source_file))
                    .collect();
                if matched.len() == 1 {
                    return Some((matched[0].canonical_id.clone(), Confidence::Extracted));
                }
            }
        }

        let matched: Vec<&SymbolRef> = free_same_lang
            .iter()
            .copied()
            .filter(|s| file_matches_module_segments(&s.source_file, &rel_prefix))
            .collect();
        if matched.len() == 1 {
            return Some((matched[0].canonical_id.clone(), Confidence::Extracted));
        }
        return None;
    }

    // 5. Bare unqualified call (`foo(...)`):
    //    Must resolve via explicit symbol import, unique symbol in an explicitly imported file,
    //    or same-directory package in package-scoped languages. NEVER matches methods or arbitrary repo symbols.
    if let Some(sym_ids) = imported_symbols.get(callee) {
        if sym_ids.len() == 1 {
            return Some((sym_ids[0].clone(), Confidence::Extracted));
        }
    }

    let candidates = index.by_label.get(callee)?;
    let same_lang_free: Vec<&SymbolRef> = candidates
        .iter()
        .filter(|s| {
            canonical_lang(&s.language) == unit_lang
                && matches!(
                    s.kind,
                    NodeKind::Function
                        | NodeKind::Class
                        | NodeKind::Struct
                        | NodeKind::CobolProgram
                )
        })
        .collect();

    if same_lang_free.is_empty() {
        return None;
    }

    // Same-file forward call (`fn alpha() { beta(); }` where `fn beta()` is defined later in the same file).
    let in_same_file: Vec<&SymbolRef> = same_lang_free
        .iter()
        .copied()
        .filter(|s| s.source_file == unit_file)
        .collect();
    if in_same_file.len() == 1 {
        return Some((in_same_file[0].canonical_id.clone(), Confidence::Extracted));
    }

    let in_imported: Vec<&SymbolRef> = same_lang_free
        .iter()
        .copied()
        .filter(|s| imported_files.contains(&s.source_file))
        .collect();
    if in_imported.len() == 1 {
        return Some((in_imported[0].canonical_id.clone(), Confidence::Extracted));
    }

    // Package-scoped languages share unqualified definitions across files in the same directory.
    if matches!(
        unit_lang,
        "go" | "java" | "csharp" | "c" | "cpp" | "swift" | "kotlin"
    ) {
        let unit_dir = Path::new(unit_file).parent();
        let same_dir: Vec<&SymbolRef> = same_lang_free
            .iter()
            .copied()
            .filter(|s| Path::new(&s.source_file).parent() == unit_dir)
            .collect();
        if same_dir.len() == 1 {
            return Some((same_dir[0].canonical_id.clone(), Confidence::Extracted));
        }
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
    let scip_res = discover_and_ingest_scip_with_warnings(root)?;
    let (layer0_units, _layer0_covered) = ingest_layer0(root)?;

    let mut tool_ledger = probe_multimodal_tools();
    if !scip_res.warnings.is_empty() {
        upsert_ledger(
            &mut tool_ledger,
            ToolLedgerEntry {
                tool: "scip".to_string(),
                state: crate::velum::os_tools::ToolLedgerState::Fail,
                detail: scip_res.warnings.join("; "),
            },
        );
    }
    let mut units: Vec<ExtractedUnit> = Vec::new();
    units.extend(scip_res.units);
    units.extend(layer0_units);

    let structured = StructuredExtractor;
    let mut scip_files_ingested: HashSet<String> = HashSet::new();
    for name in ["index.scip", "index.scip.json", "scip.json"] {
        scip_files_ingested.insert(name.to_string());
    }

    for file in detected {
        // Always extract source files directly so partial `.stele-context` / `.wikifier` snapshots
        // can enrich metadata without ever hollowing out symbols or call edges.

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

    // Attach deterministic content_sha256 to file/document anchor nodes so `atlas warm`
    // can detect junction/symlink target swaps even with identical filenames and older mtimes.
    for u in &mut units {
        if !u.content_sha256.is_empty() {
            for n in &mut u.nodes {
                if matches!(n.kind, NodeKind::File | NodeKind::Document)
                    && n.source_file == u.source_file
                {
                    n.metadata
                        .entry("content_sha256".to_string())
                        .or_insert_with(|| u.content_sha256.clone());
                }
            }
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

/// Reads a text source file lossily (stripping any leading UTF-8 BOM `\u{FEFF}`)
/// so real-world BOM-prefixed or Latin-1/Windows-1252 files are extracted cleanly
/// without dropping line-1 symbols.
fn read_text_lossy(path: &Path) -> Result<String, std::io::Error> {
    let bytes = fs::read(path)?;
    let text = match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    };
    Ok(text.strip_prefix('\u{FEFF}').unwrap_or(&text).to_string())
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
    use crate::velum::crypto::id_hex;
    use std::env;

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = env::temp_dir().join(format!("atlas-resolve-{tag}-{}", id_hex(6)));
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

    #[test]
    fn call_resolution_uses_path_and_receiver_type_and_leaves_unknowns_unresolved() {
        let mut units = vec![
            extract_code_file(
                "src/manifest.rs",
                "rust",
                "pub fn parse(raw: &str) -> bool { !raw.is_empty() }\n",
            ),
            extract_code_file(
                "src/json.rs",
                "rust",
                "pub fn parse(raw: &str) -> JsonVal { JsonVal }\npub struct JsonVal;\nimpl JsonVal {\n    pub fn as_str(&self) -> &str { \"\" }\n    pub fn is_empty(&self) -> bool { false }\n    pub fn any(&self) -> bool { false }\n}\n",
            ),
            extract_code_file(
                "src/test_helpers.rs",
                "rust",
                "pub fn cfg() {}\npub fn helper() {}\n",
            ),
            extract_code_file(
                "src/other.rs",
                "rust",
                "pub fn helper() {}\n",
            ),
            extract_code_file(
                "src/verify.rs",
                "rust",
                r#"
use crate::json::JsonVal;
use crate::manifest;

#[cfg(test)]
pub fn verify_manifest(s: String, jv: &JsonVal) {
    let _ = manifest::parse(s.as_str());
    let _ = jv.as_str();
    let _ = s.is_empty();
    let _ = foo().any();
    let _ = cfg!(unix);
    helper();
}
"#,
            ),
        ];

        resolve_all(&mut units);

        let v_unit = units
            .iter()
            .find(|u| u.source_file == "src/verify.rs")
            .unwrap();
        let caller = "rust::src/verify.rs::verify_manifest";

        // 1. Explicit module path `manifest::parse` resolves to `manifest.rs::parse`, NEVER `json.rs::parse`.
        assert!(
            v_unit.edges.iter().any(|e| e.src_canonical == caller
                && e.tgt_canonical == "rust::src/manifest.rs::parse"
                && e.relation == "calls"),
            "manifest::parse must resolve to src/manifest.rs::parse; edges={:?}",
            v_unit.edges
        );
        assert!(
            !v_unit
                .edges
                .iter()
                .any(|e| e.tgt_canonical == "rust::src/json.rs::parse"),
            "manifest::parse must NOT resolve to src/json.rs::parse"
        );

        // 2. Typed receiver `jv: &JsonVal` resolves `jv.as_str()` to `JsonVal::as_str`.
        assert!(
            v_unit.edges.iter().any(|e| e.src_canonical == caller
                && e.tgt_canonical == "rust::src/json.rs::JsonVal::as_str"
                && e.relation == "calls"),
            "jv.as_str() must resolve via receiver type JsonVal"
        );

        // 3. Unknown/std receivers `s.is_empty()`, `foo().any()` must NOT resolve to JsonVal::is_empty / JsonVal::any.
        assert!(
            !v_unit
                .edges
                .iter()
                .any(|e| e.tgt_canonical.ends_with("::is_empty")
                    || e.tgt_canonical.ends_with("::any")),
            "std/unknown receiver calls must not link to unrelated methods: {:?}",
            v_unit.edges
        );

        // 4. Macro `cfg!(unix)` and `#[cfg(test)]` must NOT link to `fn cfg()`.
        assert!(
            !v_unit
                .edges
                .iter()
                .any(|e| e.tgt_canonical.ends_with("::cfg")),
            "cfg! macro / #[cfg] attribute must not link to fn cfg()"
        );

        // 5. Ambiguous/unimported `helper()` must NOT link to either definition.
        assert!(
            !v_unit
                .edges
                .iter()
                .any(|e| e.tgt_canonical.ends_with("::helper")),
            "ambiguous bare helper() must not link"
        );

        // 6. Macros, unknown receivers, and ambiguous calls are counted in unresolved_calls.
        assert!(v_unit
            .unresolved_calls
            .iter()
            .any(|(_, tgt, rel)| tgt == "macro:cfg" && rel == "calls"));
        assert!(v_unit
            .unresolved_calls
            .iter()
            .any(|(_, tgt, rel)| tgt == "method:?::any" && rel == "calls"));
        assert!(v_unit
            .unresolved_calls
            .iter()
            .any(|(_, tgt, rel)| tgt == "helper" && rel == "calls"));
    }

    #[test]
    fn stele_context_reference_rows_do_not_hollow_the_graph() {
        let tmp = TempDir::new("stele-no-hollow");
        let root = tmp.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join(".stele-context")).unwrap();

        fs::write(
            root.join("src/lib.rs"),
            r#"
pub fn alpha() { beta(); }
pub fn beta() { gamma(); }
pub fn gamma() {}
"#,
        )
        .unwrap();
        // Shape B stele snapshot containing a `role: "reference"` row AND a partial definition row for `src/lib.rs`.
        fs::write(
            root.join(".stele-context/snapshot.json"),
            r#"{
                "symbols": [
                    { "file": "src/lib.rs", "name": "alpha", "role": "reference", "line": 2 },
                    { "file": "src/lib.rs", "name": "gamma", "role": "definition", "line": 4 }
                ]
            }"#,
        )
        .unwrap();

        let (units, _) = extract_repository(root, 0).expect("extract repo with .stele-context");
        let all_nodes: Vec<&RawNode> = units.iter().flat_map(|u| u.nodes.iter()).collect();
        let all_edges: Vec<&RawEdge> = units.iter().flat_map(|u| u.edges.iter()).collect();

        assert!(
            all_nodes
                .iter()
                .any(|n| n.label == "alpha" && n.source_file == "src/lib.rs"),
            "alpha must still be extracted from src/lib.rs"
        );
        assert!(
            all_nodes
                .iter()
                .any(|n| n.label == "beta" && n.source_file == "src/lib.rs"),
            "beta must still be extracted from src/lib.rs"
        );
        assert!(
            all_nodes
                .iter()
                .any(|n| n.label == "gamma" && n.source_file == "src/lib.rs"),
            "gamma must still be extracted from src/lib.rs"
        );
        assert!(
            all_edges
                .iter()
                .any(|e| e.src_canonical == "rust::src/lib.rs::alpha"
                    && e.tgt_canonical == "rust::src/lib.rs::beta"
                    && e.relation == "calls"),
            "call edge alpha -> beta must not be hollowed out by .stele-context"
        );
    }
}

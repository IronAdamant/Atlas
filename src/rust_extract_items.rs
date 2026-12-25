//! Rust item, trait, inherent/trait `impl` block, and function node registration helpers
//! supporting [`crate::rust_extract`].

use std::collections::BTreeMap;

use crate::extract_code::{brace_delta, inline_brace_body, read_ident, split_word, ExtractCtx};
use crate::rust_extract_helpers::{last_type_ident, scan_inline_rust_fns};
use crate::rust_precision::RustCfgAttrs;
use crate::types::{Confidence, NodeKind, RawEdge};

/// Active lexical block scope (`mod`, `struct`, `trait`, or `impl`) with inherited `#[cfg(...)]`.
pub(crate) struct RustScopeFrame {
    pub(crate) close_depth: i32,
    pub(crate) kind: &'static str,
    pub(crate) owner_name: String,
    pub(crate) owner_canonical: String,
    pub(crate) impl_trait: Option<String>,
    pub(crate) cfg: RustCfgAttrs,
}

pub(crate) fn make_scope(
    close_depth: i32,
    kind: &'static str,
    owner_name: String,
    owner_canonical: String,
    impl_trait: Option<String>,
    cfg: RustCfgAttrs,
) -> RustScopeFrame {
    RustScopeFrame {
        close_depth,
        kind,
        owner_name,
        owner_canonical,
        impl_trait,
        cfg,
    }
}

pub(crate) fn push_or_pend_scope(
    trimmed: &str,
    mline: &str,
    frame: RustScopeFrame,
    scope_stack: &mut Vec<RustScopeFrame>,
    pending_scope: &mut Option<RustScopeFrame>,
) {
    if trimmed.contains('{') {
        if brace_delta(mline) > 0 {
            scope_stack.push(frame);
        }
    } else {
        *pending_scope = Some(frame);
    }
}

pub(crate) fn tag_new_rust_edges(edges: &mut [RawEdge], start_idx: usize, cfg: &RustCfgAttrs) {
    if cfg.is_empty() {
        return;
    }
    for edge in edges.iter_mut().skip(start_idx) {
        cfg.apply_to_metadata(&mut edge.metadata);
    }
}

pub(crate) fn rust_def_meta(
    decl_kind: &str,
    item_kind: &str,
    cfg: &RustCfgAttrs,
) -> BTreeMap<String, String> {
    let mut meta = BTreeMap::new();
    meta.insert("rust_decl_kind".to_string(), decl_kind.to_string());
    meta.insert("rust_item_kind".to_string(), item_kind.to_string());
    cfg.apply_to_metadata(&mut meta);
    meta
}

fn rust_assoc_owner(
    scope_stack: &[RustScopeFrame],
    meta: &mut BTreeMap<String, String>,
) -> (Option<String>, &'static str) {
    match scope_stack.last() {
        Some(frame) if frame.kind == "impl" => {
            meta.insert("owner".to_string(), frame.owner_name.clone());
            meta.insert("impl_for".to_string(), frame.owner_name.clone());
            if let Some(ref tr) = frame.impl_trait {
                meta.insert("impl_trait".to_string(), tr.clone());
                meta.insert("impl_kind".to_string(), "trait".to_string());
                (Some(frame.owner_name.clone()), "trait_impl")
            } else {
                meta.insert("impl_kind".to_string(), "inherent".to_string());
                (Some(frame.owner_name.clone()), "inherent_impl")
            }
        }
        Some(frame) if frame.kind == "trait" => {
            meta.insert("owner".to_string(), frame.owner_name.clone());
            (Some(frame.owner_name.clone()), "trait_method")
        }
        _ => (None, "definition"),
    }
}

/// Registers a Rust `type`, `const`, or `static` item (including associated `impl`/`trait` items).
pub(crate) fn add_rust_value_or_type_item(
    ctx: &mut ExtractCtx,
    no_vis: &str,
    line_no: u32,
    scope_stack: &[RustScopeFrame],
    eff_cfg: &RustCfgAttrs,
) -> bool {
    let (item_kind, node_kind, rest, allow_assoc) = if let Some(r) = no_vis.strip_prefix("type ") {
        ("type", NodeKind::Class, r, true)
    } else if let Some(r) = no_vis.strip_prefix("const ") {
        ("const", NodeKind::Constant, r, true)
    } else if let Some(r) = no_vis.strip_prefix("static ") {
        let r = r.trim_start();
        (
            "static",
            NodeKind::Variable,
            r.strip_prefix("mut ").unwrap_or(r),
            false,
        )
    } else {
        return false;
    };
    let Some(name) = read_ident(rest) else {
        return false;
    };
    let mut meta = BTreeMap::new();
    let (parent, decl_kind) = if allow_assoc {
        rust_assoc_owner(scope_stack, &mut meta)
    } else {
        (None, "definition")
    };
    meta.insert("rust_decl_kind".to_string(), decl_kind.to_string());
    meta.insert("rust_item_kind".to_string(), item_kind.to_string());
    eff_cfg.apply_to_metadata(&mut meta);
    ctx.add_symbol(name, node_kind, line_no, parent.as_deref(), meta);
    true
}

/// Registers a Rust free `fn`, trait method, inherent `impl` method, or trait `impl` method.
pub(crate) fn add_rust_fn_node(
    ctx: &mut ExtractCtx,
    fn_name: &str,
    line_no: u32,
    active: Option<&RustScopeFrame>,
    eff_cfg: &RustCfgAttrs,
) -> String {
    match active {
        Some(frame) if frame.kind == "trait" => {
            let mut meta = rust_def_meta("trait_method", "method", eff_cfg);
            meta.insert("owner".to_string(), frame.owner_name.clone());
            meta.insert("trait_method".to_string(), "true".to_string());
            let mid = ctx.add_symbol(
                fn_name,
                NodeKind::Method,
                line_no,
                Some(&frame.owner_name),
                meta,
            );
            ctx.append_node_meta_csv(&frame.owner_canonical, "trait_methods", fn_name);
            mid
        }
        Some(frame) if frame.kind == "impl" => {
            let (decl, kind_lbl) = if frame.impl_trait.is_some() {
                ("trait_impl", "trait")
            } else {
                ("inherent_impl", "inherent")
            };
            let mut meta = rust_def_meta(decl, "method", eff_cfg);
            meta.insert("owner".to_string(), frame.owner_name.clone());
            meta.insert("impl_for".to_string(), frame.owner_name.clone());
            meta.insert("impl_kind".to_string(), kind_lbl.to_string());
            if let Some(ref tr) = frame.impl_trait {
                meta.insert("impl_trait".to_string(), tr.clone());
            }
            ctx.add_symbol(
                fn_name,
                NodeKind::Method,
                line_no,
                Some(&frame.owner_name),
                meta,
            )
        }
        _ => ctx.add_symbol(
            fn_name,
            NodeKind::Function,
            line_no,
            None,
            rust_def_meta("definition", "fn", eff_cfg),
        ),
    }
}

/// Registers an inherent `impl Type` or trait `impl Trait for Type` header and opens its scope.
#[allow(clippy::too_many_arguments)]
pub(crate) fn register_rust_impl_header(
    ctx: &mut ExtractCtx,
    rest: &str,
    mline: &str,
    line_no: u32,
    brace_depth: i32,
    eff_cfg: RustCfgAttrs,
    scope_stack: &mut Vec<RustScopeFrame>,
    pending_scope: &mut Option<RustScopeFrame>,
) {
    let trimmed = mline.trim();
    let header = rest.split('{').next().unwrap_or(rest).trim();
    let (trait_opt, type_name) = match split_word(header, " for ") {
        Some((t, f)) => (Some(last_type_ident(t)), last_type_ident(f)),
        None => (None, last_type_ident(header)),
    };
    if type_name.is_empty() || trait_opt.as_deref() == Some("") {
        return;
    }

    let type_id = if let Some(ref trait_name) = trait_opt {
        let tid = ctx.local_defs.get(&type_name).cloned().unwrap_or_else(|| {
            let mut ref_meta = rust_def_meta("trait_impl_ref", "struct", &eff_cfg);
            ref_meta.insert("site_role".to_string(), "reference".to_string());
            ctx.add_symbol(&type_name, NodeKind::Struct, line_no, None, ref_meta)
        });
        ctx.append_node_meta_csv(&tid, "implements", trait_name);
        let edge_start = ctx.edges.len();
        if let Some(trait_id) = ctx.local_defs.get(trait_name).cloned() {
            ctx.add_edge(
                &tid,
                &trait_id,
                "implements",
                Confidence::Extracted,
                line_no,
                "rust impl Trait for Type",
            );
        } else {
            ctx.record_unresolved_rel(&tid, trait_name, "implements");
        }
        tag_new_rust_edges(&mut ctx.edges, edge_start, &eff_cfg);
        tid
    } else {
        ctx.local_defs
            .get(&type_name)
            .cloned()
            .unwrap_or_else(|| format!("rust::{}::{}", ctx.rel_path, type_name))
    };

    if let Some(inline_body) = inline_brace_body(trimmed) {
        let (decl, kind_lbl) = if trait_opt.is_some() {
            ("trait_impl", "trait")
        } else {
            ("inherent_impl", "inherent")
        };
        for fn_name in scan_inline_rust_fns(inline_body) {
            let mut meta = rust_def_meta(decl, "method", &eff_cfg);
            meta.insert("owner".to_string(), type_name.clone());
            meta.insert("impl_for".to_string(), type_name.clone());
            meta.insert("impl_kind".to_string(), kind_lbl.to_string());
            if let Some(ref tr) = trait_opt {
                meta.insert("impl_trait".to_string(), tr.clone());
            }
            ctx.add_symbol(&fn_name, NodeKind::Method, line_no, Some(&type_name), meta);
        }
    } else if !trimmed.ends_with(';') {
        push_or_pend_scope(
            trimmed,
            mline,
            make_scope(brace_depth, "impl", type_name, type_id, trait_opt, eff_cfg),
            scope_stack,
            pending_scope,
        );
    }
}

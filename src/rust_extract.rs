//! Rust-native precision symbol, impl-block, and call-edge extractor (`<500` exec LOC).
//!
//! Drives the line-by-line Rust scope state machine on top of [`crate::rust_lexer::mask_rust_source`],
//! [`crate::rust_precision`], [`crate::rust_extract_helpers`], and [`crate::rust_extract_items`].

use std::collections::HashMap;

use crate::extract_code::{
    brace_delta, inline_brace_body, read_ident, skip_generics_after_lt, ExtractCtx,
};
use crate::rust_extract_helpers::{
    capture_struct_field, collect_rust_let_binding, collect_rust_param_types, expand_rust_use,
    parse_rust_fn_name, strip_rust_vis,
};
use crate::rust_extract_items::{
    add_rust_fn_node, add_rust_value_or_type_item, make_scope, push_or_pend_scope,
    register_rust_impl_header, rust_def_meta, tag_new_rust_edges, RustScopeFrame,
};
use crate::rust_precision::{
    bracket_delta, mask_rust_comments, mask_rust_source, parse_rust_attribute_block,
    strip_leading_rust_attrs, RustCfgAttrs,
};
use crate::types::NodeKind;

struct RustFnFrame {
    close_depth: i32,
    start_line: u32,
    canonical_id: String,
    vars: HashMap<String, String>,
    cfg: RustCfgAttrs,
}

fn active_rust_cfg(
    file_cfg: &RustCfgAttrs,
    scopes: &[RustScopeFrame],
    fns: &[RustFnFrame],
    pending: &RustCfgAttrs,
) -> RustCfgAttrs {
    let mut out = file_cfg.clone();
    for s in scopes {
        out.merge_from(&s.cfg);
    }
    for f in fns {
        out.merge_from(&f.cfg);
    }
    out.merge_from(pending);
    out
}

fn apply_parsed_attr(
    raw: &str,
    pending_attrs: &mut RustCfgAttrs,
    scope_stack: &mut [RustScopeFrame],
    file_cfg: &mut RustCfgAttrs,
) {
    let mut inner = RustCfgAttrs::default();
    parse_rust_attribute_block(raw, pending_attrs, &mut inner);
    if !inner.is_empty() {
        if let Some(top) = scope_stack.last_mut() {
            top.cfg.merge_from(&inner);
        } else {
            file_cfg.merge_from(&inner);
        }
    }
}

/// Extracts Rust symbols, impl/trait relationships, imports, calls, and `#[cfg(...)]` metadata.
pub(crate) fn extract_rust(ctx: &mut ExtractCtx, content: &str) {
    let comment_masked = mask_rust_comments(content);
    let masked = mask_rust_source(content);
    let mut brace_depth: i32 = 0;

    let mut file_cfg = RustCfgAttrs::default();
    let mut pending_attrs = RustCfgAttrs::default();
    let mut pending_attr_raw: Option<String> = None;
    let mut pending_attr_brackets: i32 = 0;

    let mut scope_stack: Vec<RustScopeFrame> = Vec::new();
    let mut pending_scope: Option<RustScopeFrame> = None;
    let mut pending_impl_header: Option<(i32, u32, String, RustCfgAttrs)> = None;
    let mut fn_stack: Vec<RustFnFrame> = Vec::new();
    let mut pending_fn: Option<RustFnFrame> = None;
    let mut pending_use: Option<String> = None;
    let mut field_types: HashMap<(String, String), String> = HashMap::new();
    let empty_vars: HashMap<String, String> = HashMap::new();

    for (idx, mline) in masked.iter().enumerate() {
        let line_no = (idx + 1) as u32;
        let attr_trimmed = comment_masked
            .get(idx)
            .map(String::as_str)
            .unwrap_or("")
            .trim();
        let trimmed_raw_masked = mline.trim();

        if let Some(mut acc) = pending_attr_raw.take() {
            acc.push(' ');
            acc.push_str(attr_trimmed);
            pending_attr_brackets += bracket_delta(mline);
            if pending_attr_brackets <= 0 {
                apply_parsed_attr(&acc, &mut pending_attrs, &mut scope_stack, &mut file_cfg);
                pending_attr_brackets = 0;
            } else {
                pending_attr_raw = Some(acc);
            }
            brace_depth += brace_delta(mline);
            continue;
        }

        if trimmed_raw_masked.starts_with("#[") || trimmed_raw_masked.starts_with("#![") {
            let bdelta = bracket_delta(mline);
            if bdelta > 0 {
                pending_attr_raw = Some(attr_trimmed.to_string());
                pending_attr_brackets = bdelta;
                brace_depth += brace_delta(mline);
                continue;
            }
            apply_parsed_attr(
                attr_trimmed,
                &mut pending_attrs,
                &mut scope_stack,
                &mut file_cfg,
            );
            if strip_leading_rust_attrs(trimmed_raw_masked)
                .trim()
                .is_empty()
            {
                brace_depth += brace_delta(mline);
                continue;
            }
        }

        let trimmed = strip_leading_rust_attrs(trimmed_raw_masked).trim();
        if trimmed.is_empty() {
            brace_depth += brace_delta(mline);
            continue;
        }

        if let Some(mut acc) = pending_use.take() {
            acc.push(' ');
            acc.push_str(trimmed);
            if trimmed.contains(';') {
                for item in expand_rust_use(acc.trim_end_matches(';').trim()) {
                    ctx.record_import(&item);
                }
            } else {
                pending_use = Some(acc);
            }
            brace_depth += brace_delta(mline);
            continue;
        }

        if let Some((open_d, impl_line, mut acc, impl_cfg)) = pending_impl_header.take() {
            acc.push(' ');
            acc.push_str(trimmed);
            if trimmed.contains('{') || trimmed.ends_with(';') {
                register_rust_impl_header(
                    ctx,
                    &acc,
                    mline,
                    impl_line,
                    open_d,
                    impl_cfg,
                    &mut scope_stack,
                    &mut pending_scope,
                );
            } else {
                pending_impl_header = Some((open_d, impl_line, acc, impl_cfg));
            }
            brace_depth += brace_delta(mline);
            continue;
        }

        let current_owner: Option<String> = scope_stack
            .iter()
            .rev()
            .find(|s| s.kind == "impl" || s.kind == "trait")
            .map(|s| s.owner_name.clone());

        if pending_scope
            .as_ref()
            .is_some_and(|ps| brace_depth == ps.close_depth)
        {
            if trimmed.contains('{') {
                let ps = pending_scope.take().unwrap();
                if brace_delta(mline) > 0 {
                    scope_stack.push(ps);
                }
            } else if trimmed.ends_with(';') {
                pending_scope = None;
            }
        }

        let mut consumed_pending_fn = false;
        if pending_fn
            .as_ref()
            .is_some_and(|pf| brace_depth == pf.close_depth)
        {
            consumed_pending_fn = true;
            if let Some(open_pos) = mline.find('{') {
                let mut pf = pending_fn.take().unwrap();
                collect_rust_param_types(
                    &mline[..open_pos],
                    current_owner.as_deref(),
                    &mut pf.vars,
                );
                let edge_start = ctx.edges.len();
                ctx.record_line_calls(
                    &pf.canonical_id,
                    &mline[open_pos + 1..],
                    line_no,
                    current_owner.as_deref(),
                    &pf.vars,
                    &field_types,
                );
                tag_new_rust_edges(&mut ctx.edges, edge_start, &pf.cfg);
                if brace_delta(mline) > 0 {
                    fn_stack.push(pf);
                } else {
                    ctx.fn_spans.push((pf.start_line, line_no, pf.canonical_id));
                }
            } else if trimmed.ends_with(';') {
                pending_fn = None;
            } else if let Some(ref mut pf_mut) = pending_fn {
                collect_rust_param_types(mline, current_owner.as_deref(), &mut pf_mut.vars);
            }
        }

        if !consumed_pending_fn {
            if fn_stack.is_empty() {
                if let Some(top) = scope_stack.last().filter(|t| t.kind == "struct") {
                    capture_struct_field(trimmed, &top.owner_name, &mut field_types);
                }
            }

            let no_vis = strip_rust_vis(trimmed);
            let mut consumed_item = false;

            if let Some(after_mod) = no_vis.strip_prefix("mod ") {
                if let Some(name) = read_ident(after_mod) {
                    let eff_cfg =
                        active_rust_cfg(&file_cfg, &scope_stack, &fn_stack, &pending_attrs);
                    pending_attrs = RustCfgAttrs::default();
                    let id = ctx.add_symbol(
                        name,
                        NodeKind::Module,
                        line_no,
                        None,
                        rust_def_meta("definition", "mod", &eff_cfg),
                    );
                    if trimmed.ends_with(';') {
                        ctx.record_import(name);
                    } else {
                        push_or_pend_scope(
                            trimmed,
                            mline,
                            make_scope(brace_depth, "mod", name.to_string(), id, None, eff_cfg),
                            &mut scope_stack,
                            &mut pending_scope,
                        );
                    }
                    consumed_item = true;
                }
            } else if let Some(after_use) = no_vis.strip_prefix("use ") {
                pending_attrs = RustCfgAttrs::default();
                if trimmed.contains(';') {
                    for item in expand_rust_use(after_use.trim_end_matches(';').trim()) {
                        ctx.record_import(&item);
                    }
                } else {
                    pending_use = Some(after_use.to_string());
                }
                consumed_item = true;
            } else if let Some(rest) = no_vis.strip_prefix("struct ") {
                if let Some(name) = read_ident(rest) {
                    let eff_cfg =
                        active_rust_cfg(&file_cfg, &scope_stack, &fn_stack, &pending_attrs);
                    pending_attrs = RustCfgAttrs::default();
                    let sid = ctx.add_symbol(
                        name,
                        NodeKind::Struct,
                        line_no,
                        None,
                        rust_def_meta("definition", "struct", &eff_cfg),
                    );
                    if !trimmed.ends_with(';') && !trimmed.contains('(') {
                        push_or_pend_scope(
                            trimmed,
                            mline,
                            make_scope(brace_depth, "struct", name.to_string(), sid, None, eff_cfg),
                            &mut scope_stack,
                            &mut pending_scope,
                        );
                    }
                    consumed_item = true;
                }
            } else if let Some(rest) = no_vis.strip_prefix("enum ") {
                if let Some(name) = read_ident(rest) {
                    let eff_cfg =
                        active_rust_cfg(&file_cfg, &scope_stack, &fn_stack, &pending_attrs);
                    pending_attrs = RustCfgAttrs::default();
                    ctx.add_symbol(
                        name,
                        NodeKind::Class,
                        line_no,
                        None,
                        rust_def_meta("definition", "enum", &eff_cfg),
                    );
                    consumed_item = true;
                }
            } else if let Some(rest) = no_vis.strip_prefix("trait ") {
                if let Some(name) = read_ident(rest) {
                    let eff_cfg =
                        active_rust_cfg(&file_cfg, &scope_stack, &fn_stack, &pending_attrs);
                    pending_attrs = RustCfgAttrs::default();
                    let id = ctx.add_symbol(
                        name,
                        NodeKind::Trait,
                        line_no,
                        None,
                        rust_def_meta("definition", "trait", &eff_cfg),
                    );
                    if let Some(inline_body) = inline_brace_body(trimmed) {
                        for stmt in inline_body.split(';') {
                            if let Some(fn_name) = parse_rust_fn_name(strip_rust_vis(stmt.trim())) {
                                let mut mmeta = rust_def_meta("trait_method", "method", &eff_cfg);
                                mmeta.insert("owner".to_string(), name.to_string());
                                mmeta.insert("trait_method".to_string(), "true".to_string());
                                ctx.add_symbol(
                                    fn_name,
                                    NodeKind::Method,
                                    line_no,
                                    Some(name),
                                    mmeta,
                                );
                                ctx.append_node_meta_csv(&id, "trait_methods", fn_name);
                            }
                        }
                    } else if !trimmed.ends_with(';') {
                        push_or_pend_scope(
                            trimmed,
                            mline,
                            make_scope(brace_depth, "trait", name.to_string(), id, None, eff_cfg),
                            &mut scope_stack,
                            &mut pending_scope,
                        );
                    }
                    consumed_item = true;
                }
            } else if fn_stack.is_empty()
                && (no_vis.starts_with("type ")
                    || no_vis.starts_with("const ")
                    || no_vis.starts_with("static "))
            {
                let eff_cfg = active_rust_cfg(&file_cfg, &scope_stack, &fn_stack, &pending_attrs);
                if add_rust_value_or_type_item(ctx, no_vis, line_no, &scope_stack, &eff_cfg) {
                    pending_attrs = RustCfgAttrs::default();
                    consumed_item = true;
                }
            } else if let Some(rest) = no_vis
                .strip_prefix("impl ")
                .or_else(|| no_vis.strip_prefix("impl<").map(skip_generics_after_lt))
                .or_else(|| no_vis.strip_prefix("unsafe impl "))
            {
                let eff_cfg = active_rust_cfg(&file_cfg, &scope_stack, &fn_stack, &pending_attrs);
                pending_attrs = RustCfgAttrs::default();
                if trimmed.contains('{') || trimmed.ends_with(';') {
                    register_rust_impl_header(
                        ctx,
                        rest,
                        mline,
                        line_no,
                        brace_depth,
                        eff_cfg,
                        &mut scope_stack,
                        &mut pending_scope,
                    );
                } else {
                    pending_impl_header = Some((brace_depth, line_no, rest.to_string(), eff_cfg));
                }
                consumed_item = true;
            } else if let Some(fn_name) = parse_rust_fn_name(no_vis) {
                let eff_cfg = active_rust_cfg(&file_cfg, &scope_stack, &fn_stack, &pending_attrs);
                pending_attrs = RustCfgAttrs::default();
                let active = if fn_stack.is_empty() {
                    scope_stack.last()
                } else {
                    None
                };
                let fid = add_rust_fn_node(ctx, fn_name, line_no, active, &eff_cfg);
                let mut vars = HashMap::new();
                collect_rust_param_types(mline, current_owner.as_deref(), &mut vars);
                if let Some(open_pos) = mline.find('{') {
                    let edge_start = ctx.edges.len();
                    ctx.record_line_calls(
                        &fid,
                        &mline[open_pos + 1..],
                        line_no,
                        current_owner.as_deref(),
                        &vars,
                        &field_types,
                    );
                    tag_new_rust_edges(&mut ctx.edges, edge_start, &eff_cfg);
                    if brace_delta(mline) > 0 {
                        fn_stack.push(RustFnFrame {
                            close_depth: brace_depth,
                            start_line: line_no,
                            canonical_id: fid,
                            vars,
                            cfg: eff_cfg,
                        });
                    } else {
                        ctx.fn_spans.push((line_no, line_no, fid));
                    }
                } else if !trimmed.ends_with(';') {
                    pending_fn = Some(RustFnFrame {
                        close_depth: brace_depth,
                        start_line: line_no,
                        canonical_id: fid,
                        vars,
                        cfg: eff_cfg,
                    });
                }
                consumed_item = true;
            }

            if !consumed_item {
                if !trimmed.starts_with('#') {
                    pending_attrs = RustCfgAttrs::default();
                }
                if let Some(top_fn) = fn_stack.last_mut() {
                    collect_rust_let_binding(trimmed, current_owner.as_deref(), &mut top_fn.vars);
                }
                let (caller, caller_cfg) = match fn_stack.last() {
                    Some(top) => (top.canonical_id.clone(), top.cfg.clone()),
                    None => (
                        ctx.file_id.clone(),
                        active_rust_cfg(
                            &file_cfg,
                            &scope_stack,
                            &fn_stack,
                            &RustCfgAttrs::default(),
                        ),
                    ),
                };
                let vars_ref = fn_stack.last().map(|f| &f.vars).unwrap_or(&empty_vars);
                let edge_start = ctx.edges.len();
                ctx.record_line_calls(
                    &caller,
                    mline,
                    line_no,
                    current_owner.as_deref(),
                    vars_ref,
                    &field_types,
                );
                tag_new_rust_edges(&mut ctx.edges, edge_start, &caller_cfg);
            }
        }

        brace_depth += brace_delta(mline);
        while scope_stack
            .last()
            .is_some_and(|t| brace_depth <= t.close_depth)
        {
            scope_stack.pop();
        }
        while fn_stack
            .last()
            .is_some_and(|t| brace_depth <= t.close_depth)
        {
            let frame = fn_stack.pop().unwrap();
            ctx.fn_spans
                .push((frame.start_line, line_no, frame.canonical_id));
        }
    }
    let last_line = masked.len().max(1) as u32;
    while let Some(frame) = fn_stack.pop() {
        ctx.fn_spans
            .push((frame.start_line, last_line, frame.canonical_id));
    }
}

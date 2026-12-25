//! Pure-`std` SCIP binary protobuf + JSON decoder and `ExtractedUnit` converter.
//!
//! Directly decodes standard protobuf wire types (varint `0`, 64-bit `1`,
//! length-delimited `2`, 32-bit `5`) for SCIP `Index`, `Document`, `Occurrence`,
//! `SymbolInformation`, and `Relationship`, plus SCIP JSON exports. Emits
//! compiler-exact `scip_def`, `scip_ref`, `scip_impl`, and `scip_typed` edges
//! with `Confidence::Extracted`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::types::{Confidence, ExtractedUnit, NodeKind, RawEdge, RawNode};
use crate::velum::crypto::sha256_hex;
use crate::velum::json::JsonValue;

/// SCIP `SymbolRole` bit flags.
pub const SYMBOL_ROLE_DEFINITION: i32 = 0x01;
pub const SYMBOL_ROLE_IMPORT: i32 = 0x02;
pub const SYMBOL_ROLE_WRITE_ACCESS: i32 = 0x04;
pub const SYMBOL_ROLE_READ_ACCESS: i32 = 0x08;

const MAX_PROTO_DEPTH: usize = 64;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScipMetadata {
    pub tool_name: String,
    pub tool_version: String,
    pub project_root: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScipRelationship {
    pub symbol: String,
    pub is_reference: bool,
    pub is_implementation: bool,
    pub is_type_definition: bool,
    pub is_definition: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScipSymbolInfo {
    pub symbol: String,
    pub documentation: Vec<String>,
    pub relationships: Vec<ScipRelationship>,
    pub kind: i32,
    pub display_name: String,
    pub enclosing_symbol: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScipOccurrence {
    pub range: Vec<i32>,
    pub symbol: String,
    pub symbol_roles: i32,
    pub enclosing_range: Vec<i32>,
}

impl ScipOccurrence {
    pub fn start_line_one_based(&self) -> u32 {
        self.range
            .first()
            .copied()
            .map(|l| (l.max(0) as u32).saturating_add(1))
            .unwrap_or(1)
    }

    pub fn is_definition(&self) -> bool {
        (self.symbol_roles & SYMBOL_ROLE_DEFINITION) != 0
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScipDocument {
    pub relative_path: String,
    pub language: String,
    pub occurrences: Vec<ScipOccurrence>,
    pub symbols: Vec<ScipSymbolInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScipIndex {
    pub metadata: ScipMetadata,
    pub documents: Vec<ScipDocument>,
    pub external_symbols: Vec<ScipSymbolInfo>,
}

// ---------------------------------------------------------------------------
// Pure-`std` Protobuf Wire Decoder (Wire Types 0, 1, 2, 5)
// ---------------------------------------------------------------------------

struct ProtoCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoCursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_varint(&mut self) -> Result<u64, String> {
        let mut val: u64 = 0;
        let mut shift: u32 = 0;
        for _ in 0..10 {
            if self.pos >= self.buf.len() {
                return Err("truncated protobuf varint".to_string());
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            val |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(val);
            }
            shift += 7;
        }
        Err("protobuf varint overflow (>10 bytes)".to_string())
    }

    fn read_tag(&mut self) -> Result<(u32, u8), String> {
        let tag = self.read_varint()?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 {
            return Err("invalid protobuf field number 0".to_string());
        }
        Ok((field_num, wire_type))
    }

    fn read_len_delimited(&mut self) -> Result<&'a [u8], String> {
        let len = self.read_varint()? as usize;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "protobuf length-delimited overflow".to_string())?;
        if end > self.buf.len() {
            return Err(format!(
                "truncated protobuf length-delimited field: need {len} bytes, have {}",
                self.buf.len() - self.pos
            ));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_string(&mut self) -> Result<String, String> {
        let bytes = self.read_len_delimited()?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| "protobuf string field is not valid UTF-8".to_string())
    }

    fn skip_field(&mut self, wire_type: u8) -> Result<(), String> {
        match wire_type {
            0 => {
                let _ = self.read_varint()?;
                Ok(())
            }
            1 => {
                let end = self
                    .pos
                    .checked_add(8)
                    .ok_or_else(|| "protobuf 64-bit skip overflow".to_string())?;
                if end > self.buf.len() {
                    return Err("truncated protobuf 64-bit field".to_string());
                }
                self.pos = end;
                Ok(())
            }
            2 => {
                let _ = self.read_len_delimited()?;
                Ok(())
            }
            5 => {
                let end = self
                    .pos
                    .checked_add(4)
                    .ok_or_else(|| "protobuf 32-bit skip overflow".to_string())?;
                if end > self.buf.len() {
                    return Err("truncated protobuf 32-bit field".to_string());
                }
                self.pos = end;
                Ok(())
            }
            other => Err(format!("unsupported protobuf wire type {other}")),
        }
    }
}

/// Decodes a binary SCIP protobuf (`index.scip`) using pure `std`.
pub fn decode_scip_binary(bytes: &[u8]) -> Result<ScipIndex, String> {
    decode_index_msg(bytes, 0)
}

fn decode_index_msg(bytes: &[u8], depth: usize) -> Result<ScipIndex, String> {
    if depth > MAX_PROTO_DEPTH {
        return Err("SCIP protobuf nesting depth exceeded".to_string());
    }
    let mut cur = ProtoCursor::new(bytes);
    let mut index = ScipIndex::default();

    while !cur.is_eof() {
        let (field, wire) = cur.read_tag()?;
        match (field, wire) {
            (1, 2) => {
                let sub = cur.read_len_delimited()?;
                index.metadata = decode_metadata_msg(sub, depth + 1)?;
            }
            (2, 2) => {
                let sub = cur.read_len_delimited()?;
                index.documents.push(decode_document_msg(sub, depth + 1)?);
            }
            (3, 2) => {
                let sub = cur.read_len_delimited()?;
                index
                    .external_symbols
                    .push(decode_symbol_info_msg(sub, depth + 1)?);
            }
            (_, w) => cur.skip_field(w)?,
        }
    }
    Ok(index)
}

fn decode_metadata_msg(bytes: &[u8], depth: usize) -> Result<ScipMetadata, String> {
    if depth > MAX_PROTO_DEPTH {
        return Err("SCIP protobuf nesting depth exceeded".to_string());
    }
    let mut cur = ProtoCursor::new(bytes);
    let mut meta = ScipMetadata::default();
    while !cur.is_eof() {
        let (field, wire) = cur.read_tag()?;
        match (field, wire) {
            (2, 2) => {
                let sub = cur.read_len_delimited()?;
                let (name, version) = decode_tool_info_msg(sub, depth + 1)?;
                meta.tool_name = name;
                meta.tool_version = version;
            }
            (3, 2) => meta.project_root = cur.read_string()?,
            (_, w) => cur.skip_field(w)?,
        }
    }
    Ok(meta)
}

fn decode_tool_info_msg(bytes: &[u8], depth: usize) -> Result<(String, String), String> {
    if depth > MAX_PROTO_DEPTH {
        return Err("SCIP protobuf nesting depth exceeded".to_string());
    }
    let mut cur = ProtoCursor::new(bytes);
    let mut name = String::new();
    let mut version = String::new();
    while !cur.is_eof() {
        let (field, wire) = cur.read_tag()?;
        match (field, wire) {
            (1, 2) => name = cur.read_string()?,
            (2, 2) => version = cur.read_string()?,
            (_, w) => cur.skip_field(w)?,
        }
    }
    Ok((name, version))
}

fn decode_document_msg(bytes: &[u8], depth: usize) -> Result<ScipDocument, String> {
    if depth > MAX_PROTO_DEPTH {
        return Err("SCIP protobuf nesting depth exceeded".to_string());
    }
    let mut cur = ProtoCursor::new(bytes);
    let mut doc = ScipDocument::default();
    while !cur.is_eof() {
        let (field, wire) = cur.read_tag()?;
        match (field, wire) {
            (1, 2) => doc.relative_path = cur.read_string()?,
            (2, 2) => {
                let sub = cur.read_len_delimited()?;
                doc.occurrences.push(decode_occurrence_msg(sub, depth + 1)?);
            }
            (3, 2) => {
                let sub = cur.read_len_delimited()?;
                doc.symbols.push(decode_symbol_info_msg(sub, depth + 1)?);
            }
            (4, 2) => doc.language = cur.read_string()?,
            (_, w) => cur.skip_field(w)?,
        }
    }
    Ok(doc)
}

fn decode_packed_i32(bytes: &[u8], out: &mut Vec<i32>) -> Result<(), String> {
    let mut cur = ProtoCursor::new(bytes);
    while !cur.is_eof() {
        let v = cur.read_varint()? as i32;
        out.push(v);
    }
    Ok(())
}

fn decode_occurrence_msg(bytes: &[u8], depth: usize) -> Result<ScipOccurrence, String> {
    if depth > MAX_PROTO_DEPTH {
        return Err("SCIP protobuf nesting depth exceeded".to_string());
    }
    let mut cur = ProtoCursor::new(bytes);
    let mut occ = ScipOccurrence::default();
    while !cur.is_eof() {
        let (field, wire) = cur.read_tag()?;
        match (field, wire) {
            (1, 2) => {
                let sub = cur.read_len_delimited()?;
                decode_packed_i32(sub, &mut occ.range)?;
            }
            (1, 0) => {
                occ.range.push(cur.read_varint()? as i32);
            }
            (2, 2) => occ.symbol = cur.read_string()?,
            (3, 0) => occ.symbol_roles = cur.read_varint()? as i32,
            (7, 2) => {
                let sub = cur.read_len_delimited()?;
                decode_packed_i32(sub, &mut occ.enclosing_range)?;
            }
            (7, 0) => {
                occ.enclosing_range.push(cur.read_varint()? as i32);
            }
            (_, w) => cur.skip_field(w)?,
        }
    }
    Ok(occ)
}

fn decode_symbol_info_msg(bytes: &[u8], depth: usize) -> Result<ScipSymbolInfo, String> {
    if depth > MAX_PROTO_DEPTH {
        return Err("SCIP protobuf nesting depth exceeded".to_string());
    }
    let mut cur = ProtoCursor::new(bytes);
    let mut info = ScipSymbolInfo::default();
    while !cur.is_eof() {
        let (field, wire) = cur.read_tag()?;
        match (field, wire) {
            (1, 2) => info.symbol = cur.read_string()?,
            (2, 2) => info.documentation.push(cur.read_string()?),
            (3, 2) => {
                let sub = cur.read_len_delimited()?;
                info.relationships
                    .push(decode_relationship_msg(sub, depth + 1)?);
            }
            (4, 0) => info.kind = cur.read_varint()? as i32,
            (5, 2) => info.display_name = cur.read_string()?,
            (7, 2) => info.enclosing_symbol = cur.read_string()?,
            (_, w) => cur.skip_field(w)?,
        }
    }
    Ok(info)
}

fn decode_relationship_msg(bytes: &[u8], depth: usize) -> Result<ScipRelationship, String> {
    if depth > MAX_PROTO_DEPTH {
        return Err("SCIP protobuf nesting depth exceeded".to_string());
    }
    let mut cur = ProtoCursor::new(bytes);
    let mut rel = ScipRelationship::default();
    while !cur.is_eof() {
        let (field, wire) = cur.read_tag()?;
        match (field, wire) {
            (1, 2) => rel.symbol = cur.read_string()?,
            (2, 0) => rel.is_reference = cur.read_varint()? != 0,
            (3, 0) => rel.is_implementation = cur.read_varint()? != 0,
            (4, 0) => rel.is_type_definition = cur.read_varint()? != 0,
            (5, 0) => rel.is_definition = cur.read_varint()? != 0,
            (_, w) => cur.skip_field(w)?,
        }
    }
    Ok(rel)
}

// ---------------------------------------------------------------------------
// SCIP JSON Decoder
// ---------------------------------------------------------------------------

fn json_get_either<'a>(val: &'a JsonValue, snake: &str, camel: &str) -> Option<&'a JsonValue> {
    val.get(snake).or_else(|| val.get(camel))
}

/// Decodes a SCIP JSON export (e.g. `scip print --json`).
pub fn decode_scip_json(input: &str) -> Result<ScipIndex, String> {
    let clean = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let root = JsonValue::parse(clean).map_err(|e| format!("SCIP JSON parse error: {e}"))?;
    let mut index = ScipIndex::default();

    if let Some(meta) = root.get("metadata") {
        if let Some(tool) = json_get_either(meta, "tool_info", "toolInfo") {
            index.metadata.tool_name = tool
                .get("name")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_string();
            index.metadata.tool_version = tool
                .get("version")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_string();
        }
        index.metadata.project_root = json_get_either(meta, "project_root", "projectRoot")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_string();
    }

    if let Some(docs) = root.get("documents").and_then(JsonValue::as_array) {
        for d in docs {
            let relative_path = json_get_either(d, "relative_path", "relativePath")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_string();
            let language = d
                .get("language")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_string();
            let mut occurrences = Vec::new();
            if let Some(occs) = d.get("occurrences").and_then(JsonValue::as_array) {
                for o in occs {
                    let range = o
                        .get("range")
                        .and_then(JsonValue::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_i64().map(|n| n as i32))
                                .collect()
                        })
                        .unwrap_or_default();
                    let enclosing_range = json_get_either(o, "enclosing_range", "enclosingRange")
                        .and_then(JsonValue::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|v| v.as_i64().map(|n| n as i32))
                                .collect()
                        })
                        .unwrap_or_default();
                    let symbol = o
                        .get("symbol")
                        .and_then(JsonValue::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let symbol_roles = json_get_either(o, "symbol_roles", "symbolRoles")
                        .and_then(JsonValue::as_i64)
                        .unwrap_or(0) as i32;
                    occurrences.push(ScipOccurrence {
                        range,
                        symbol,
                        symbol_roles,
                        enclosing_range,
                    });
                }
            }
            let mut symbols = Vec::new();
            if let Some(syms) = d.get("symbols").and_then(JsonValue::as_array) {
                for s in syms {
                    symbols.push(parse_json_symbol_info(s));
                }
            }
            index.documents.push(ScipDocument {
                relative_path,
                language,
                occurrences,
                symbols,
            });
        }
    }

    if let Some(ext) =
        json_get_either(&root, "external_symbols", "externalSymbols").and_then(JsonValue::as_array)
    {
        for s in ext {
            index.external_symbols.push(parse_json_symbol_info(s));
        }
    }

    Ok(index)
}

fn parse_json_symbol_info(s: &JsonValue) -> ScipSymbolInfo {
    let symbol = s
        .get("symbol")
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        .to_string();
    let documentation = s
        .get("documentation")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let kind = s.get("kind").and_then(JsonValue::as_i64).unwrap_or(0) as i32;
    let display_name = json_get_either(s, "display_name", "displayName")
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        .to_string();
    let enclosing_symbol = json_get_either(s, "enclosing_symbol", "enclosingSymbol")
        .and_then(JsonValue::as_str)
        .unwrap_or_default()
        .to_string();
    let mut relationships = Vec::new();
    if let Some(rels) = s.get("relationships").and_then(JsonValue::as_array) {
        for r in rels {
            relationships.push(ScipRelationship {
                symbol: r
                    .get("symbol")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_default()
                    .to_string(),
                is_reference: json_get_either(r, "is_reference", "isReference")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false),
                is_implementation: json_get_either(r, "is_implementation", "isImplementation")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false),
                is_type_definition: json_get_either(r, "is_type_definition", "isTypeDefinition")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false),
                is_definition: json_get_either(r, "is_definition", "isDefinition")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false),
            });
        }
    }
    ScipSymbolInfo {
        symbol,
        documentation,
        relationships,
        kind,
        display_name,
        enclosing_symbol,
    }
}

/// Auto-detects JSON vs binary protobuf SCIP payload and decodes it.
pub fn decode_scip_auto(bytes: &[u8]) -> Result<ScipIndex, String> {
    let clean = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let trimmed = clean.iter().copied().find(|b| !b.is_ascii_whitespace());
    if trimmed == Some(b'{') {
        let text = std::str::from_utf8(clean)
            .map_err(|_| "SCIP JSON file is not valid UTF-8".to_string())?;
        decode_scip_json(text)
    } else {
        decode_scip_binary(bytes)
    }
}

// ---------------------------------------------------------------------------
// Conversion to `Vec<ExtractedUnit>`
// ---------------------------------------------------------------------------

fn is_local_scip_symbol(symbol: &str) -> bool {
    symbol.is_empty() || symbol.starts_with("local ")
}

fn scip_canonical_id(symbol: &str) -> String {
    format!("scip::{symbol}")
}

fn parse_scip_label_and_kind(
    symbol: &str,
    display_name: &str,
    scip_kind: i32,
) -> (String, NodeKind) {
    let kind_from_enum = match scip_kind {
        7 => Some(NodeKind::Class),
        8 => Some(NodeKind::Constant),
        11 => Some(NodeKind::Class), // Enum
        17 => Some(NodeKind::Function),
        21 => Some(NodeKind::Interface),
        26 => Some(NodeKind::Method),
        29 | 30 | 35 => Some(NodeKind::Module),
        49 => Some(NodeKind::Struct),
        53 => Some(NodeKind::Trait),
        61 => Some(NodeKind::Variable),
        _ => None,
    };

    // SCIP descriptor suffixes: `().` method/fn, `#` type/class/struct, `/` namespace/module, `.` term
    let descriptor_part = symbol.rsplit(' ').next().unwrap_or(symbol);
    let inferred_kind = if let Some(k) = kind_from_enum {
        k
    } else if descriptor_part.ends_with("().") {
        if descriptor_part.contains('#') {
            NodeKind::Method
        } else {
            NodeKind::Function
        }
    } else if descriptor_part.ends_with('#') {
        NodeKind::Struct
    } else if descriptor_part.ends_with('/') {
        NodeKind::Module
    } else if descriptor_part.ends_with('.') {
        NodeKind::Variable
    } else {
        NodeKind::Concept
    };

    let label = if !display_name.trim().is_empty() {
        display_name.trim().to_string()
    } else {
        extract_short_name_from_scip(descriptor_part)
    };

    (label, inferred_kind)
}

fn extract_short_name_from_scip(descriptor: &str) -> String {
    let clean = descriptor
        .trim_end_matches("().")
        .trim_end_matches('.')
        .trim_end_matches('#')
        .trim_end_matches('/');
    let tail = clean
        .rsplit(['/', '#', '.'])
        .find(|s| !s.is_empty())
        .unwrap_or(clean);
    tail.trim_matches('`').to_string()
}

fn infer_language_from_path(rel_path: &str, doc_lang: &str) -> String {
    if !doc_lang.trim().is_empty() {
        return doc_lang.trim().to_ascii_lowercase();
    }
    crate::detect::detect_language_and_modality(rel_path)
        .map(|(l, _)| l.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

/// Converts a decoded [`ScipIndex`] into compiler-exact [`ExtractedUnit`]s.
///
/// Emits `scip_def`, `scip_ref`, `scip_impl`, and `scip_typed` edges at
/// [`Confidence::Extracted`].
pub fn scip_to_extracted_units(index: &ScipIndex) -> Vec<ExtractedUnit> {
    let mut symbol_info_map: HashMap<&str, &ScipSymbolInfo> = HashMap::new();
    for ext in &index.external_symbols {
        if !is_local_scip_symbol(&ext.symbol) {
            symbol_info_map.insert(ext.symbol.as_str(), ext);
        }
    }
    for doc in &index.documents {
        for sym in &doc.symbols {
            if !is_local_scip_symbol(&sym.symbol) {
                symbol_info_map.insert(sym.symbol.as_str(), sym);
            }
        }
    }

    let mut units = Vec::with_capacity(index.documents.len());
    for doc in &index.documents {
        let rel_path = doc.relative_path.replace('\\', "/");
        if rel_path.is_empty() {
            continue;
        }
        let lang = infer_language_from_path(&rel_path, &doc.language);
        let file_canonical = format!("file::{rel_path}");

        let mut nodes: Vec<RawNode> = Vec::new();
        let mut seen_nodes: HashSet<String> = HashSet::new();
        let mut edges: Vec<RawEdge> = Vec::new();

        // File node
        seen_nodes.insert(file_canonical.clone());
        nodes.push(RawNode {
            canonical_id: file_canonical.clone(),
            label: rel_path.clone(),
            kind: NodeKind::File,
            language: lang.clone(),
            source_file: rel_path.clone(),
            source_line: 1,
            confidence: Confidence::Extracted,
            rationale: None,
            metadata: BTreeMap::from([("source".to_string(), "scip".to_string())]),
        });

        // Collect definitions with their enclosing line spans so references can bind to enclosing def.
        let mut def_spans: Vec<(u32, u32, String)> = Vec::new();
        for occ in &doc.occurrences {
            if is_local_scip_symbol(&occ.symbol) {
                continue;
            }
            if occ.is_definition() {
                let start_line = occ.start_line_one_based();
                let end_line = if occ.enclosing_range.len() >= 4 {
                    (occ.enclosing_range[2].max(0) as u32).saturating_add(1)
                } else if occ.range.len() >= 4 {
                    (occ.range[2].max(0) as u32).saturating_add(1)
                } else {
                    start_line
                };
                def_spans.push((start_line, end_line, scip_canonical_id(&occ.symbol)));
            }
        }

        // Emit nodes & scip_def / scip_ref edges from occurrences
        for occ in &doc.occurrences {
            if is_local_scip_symbol(&occ.symbol) {
                continue;
            }
            let sym_canonical = scip_canonical_id(&occ.symbol);
            let line = occ.start_line_one_based();
            let info_opt = symbol_info_map.get(occ.symbol.as_str()).copied();
            let (label, kind) = match info_opt {
                Some(info) => parse_scip_label_and_kind(&occ.symbol, &info.display_name, info.kind),
                None => parse_scip_label_and_kind(&occ.symbol, "", 0),
            };

            if occ.is_definition() {
                if seen_nodes.insert(sym_canonical.clone()) {
                    let mut metadata = BTreeMap::new();
                    metadata.insert("scip_symbol".to_string(), occ.symbol.clone());
                    if let Some(info) = info_opt {
                        if !info.enclosing_symbol.is_empty() {
                            metadata.insert(
                                "enclosing_symbol".to_string(),
                                info.enclosing_symbol.clone(),
                            );
                        }
                    }
                    nodes.push(RawNode {
                        canonical_id: sym_canonical.clone(),
                        label,
                        kind,
                        language: lang.clone(),
                        source_file: rel_path.clone(),
                        source_line: line,
                        confidence: Confidence::Extracted,
                        rationale: None,
                        metadata,
                    });
                }

                let parent_src = info_opt
                    .filter(|i| !is_local_scip_symbol(&i.enclosing_symbol))
                    .map(|i| scip_canonical_id(&i.enclosing_symbol))
                    .unwrap_or_else(|| file_canonical.clone());

                edges.push(RawEdge {
                    src_canonical: parent_src,
                    tgt_canonical: sym_canonical,
                    relation: "scip_def".to_string(),
                    confidence: Confidence::Extracted,
                    confidence_score: 1.0,
                    weight: 1.0,
                    context: format!("SCIP definition at {rel_path}:{line}"),
                    source_file: rel_path.clone(),
                    source_location: format!("{rel_path}:{line}"),
                    metadata: BTreeMap::new(),
                });
            } else {
                // Reference occurrence: bind to tightest enclosing definition or file node
                let enclosing_src = def_spans
                    .iter()
                    .filter(|(s, e, id)| line >= *s && line <= *e && *id != sym_canonical)
                    .min_by_key(|(s, e, _)| e.saturating_sub(*s))
                    .map(|(_, _, id)| id.clone())
                    .unwrap_or_else(|| file_canonical.clone());

                if seen_nodes.insert(sym_canonical.clone()) {
                    nodes.push(RawNode {
                        canonical_id: sym_canonical.clone(),
                        label,
                        kind,
                        language: lang.clone(),
                        source_file: rel_path.clone(),
                        source_line: line,
                        confidence: Confidence::Extracted,
                        rationale: None,
                        metadata: BTreeMap::from([("scip_symbol".to_string(), occ.symbol.clone())]),
                    });
                }

                edges.push(RawEdge {
                    src_canonical: enclosing_src,
                    tgt_canonical: sym_canonical,
                    relation: "scip_ref".to_string(),
                    confidence: Confidence::Extracted,
                    confidence_score: 1.0,
                    weight: 1.0,
                    context: format!("SCIP reference at {rel_path}:{line}"),
                    source_file: rel_path.clone(),
                    source_location: format!("{rel_path}:{line}"),
                    metadata: BTreeMap::new(),
                });
            }
        }

        // Emit SymbolInformation nodes and relationships (`scip_impl`, `scip_typed`, `scip_ref`)
        for sym in &doc.symbols {
            if is_local_scip_symbol(&sym.symbol) {
                continue;
            }
            let src_canonical = scip_canonical_id(&sym.symbol);
            if seen_nodes.insert(src_canonical.clone()) {
                let (label, kind) =
                    parse_scip_label_and_kind(&sym.symbol, &sym.display_name, sym.kind);
                nodes.push(RawNode {
                    canonical_id: src_canonical.clone(),
                    label,
                    kind,
                    language: lang.clone(),
                    source_file: rel_path.clone(),
                    source_line: 1,
                    confidence: Confidence::Extracted,
                    rationale: None,
                    metadata: BTreeMap::from([("scip_symbol".to_string(), sym.symbol.clone())]),
                });
            }

            for rel in &sym.relationships {
                if is_local_scip_symbol(&rel.symbol) {
                    continue;
                }
                let tgt_canonical = scip_canonical_id(&rel.symbol);
                if seen_nodes.insert(tgt_canonical.clone()) {
                    let (label, kind) = parse_scip_label_and_kind(&rel.symbol, "", 0);
                    nodes.push(RawNode {
                        canonical_id: tgt_canonical.clone(),
                        label,
                        kind,
                        language: lang.clone(),
                        source_file: rel_path.clone(),
                        source_line: 1,
                        confidence: Confidence::Extracted,
                        rationale: None,
                        metadata: BTreeMap::from([("scip_symbol".to_string(), rel.symbol.clone())]),
                    });
                }

                if rel.is_implementation {
                    edges.push(make_scip_rel_edge(
                        &src_canonical,
                        &tgt_canonical,
                        "scip_impl",
                        &rel_path,
                    ));
                }
                if rel.is_type_definition {
                    edges.push(make_scip_rel_edge(
                        &src_canonical,
                        &tgt_canonical,
                        "scip_typed",
                        &rel_path,
                    ));
                }
                if rel.is_reference {
                    edges.push(make_scip_rel_edge(
                        &src_canonical,
                        &tgt_canonical,
                        "scip_ref",
                        &rel_path,
                    ));
                }
                if rel.is_definition {
                    edges.push(make_scip_rel_edge(
                        &src_canonical,
                        &tgt_canonical,
                        "scip_def",
                        &rel_path,
                    ));
                }
            }
        }

        let fingerprint_src = format!(
            "scip:{}:{}:{}",
            rel_path,
            doc.occurrences.len(),
            doc.symbols.len()
        );
        units.push(ExtractedUnit {
            source_file: rel_path,
            content_sha256: sha256_hex(fingerprint_src.as_bytes()),
            language: lang,
            tier: "scip".to_string(),
            nodes,
            edges,
            hyperedges: Vec::new(),
            unresolved_calls: Vec::new(),
        });
    }

    units.sort_by(|a, b| a.source_file.cmp(&b.source_file));
    units
}

fn make_scip_rel_edge(src: &str, tgt: &str, relation: &str, rel_path: &str) -> RawEdge {
    RawEdge {
        src_canonical: src.to_string(),
        tgt_canonical: tgt.to_string(),
        relation: relation.to_string(),
        confidence: Confidence::Extracted,
        confidence_score: 1.0,
        weight: 1.0,
        context: format!("SCIP relationship ({relation})"),
        source_file: rel_path.to_string(),
        source_location: format!("{rel_path}:1"),
        metadata: BTreeMap::new(),
    }
}

/// Structured output of confined SCIP discovery (units, covered files, non-fatal warnings).
#[derive(Debug, Default)]
pub struct ScipDiscovery {
    pub units: Vec<ExtractedUnit>,
    pub covered: HashSet<String>,
    pub warnings: Vec<String>,
}

/// Discovers SCIP files (`index.scip`, `scip.json`, `.scip/*.scip`) under `root`
/// and returns `(units, covered_relative_paths)`.
pub fn discover_and_ingest_scip(
    root: &Path,
) -> Result<(Vec<ExtractedUnit>, HashSet<String>), String> {
    let found = discover_and_ingest_scip_with_warnings(root)?;
    Ok((found.units, found.covered))
}

/// Discovers SCIP files strictly confined inside `root` (refusing symlinks/NTFS junctions,
/// respecting `.gitignore`/`.atlasignore`/`.atlasrc`, enforcing `MAX_MULTIMODAL_BYTES`),
/// and converts per-file SCIP read/parse errors into non-fatal warnings.
pub fn discover_and_ingest_scip_with_warnings(root: &Path) -> Result<ScipDiscovery, String> {
    let Ok(canon_root) = fs::canonicalize(root) else {
        return Ok(ScipDiscovery::default());
    };
    let mut candidates = Vec::new();
    for name in ["index.scip", "index.scip.json", "scip.json"] {
        if crate::detect::is_path_ignored(&canon_root, name) {
            continue;
        }
        let p = root.join(name);
        if let Some(safe_file) = crate::path_guards::confined_file_under(root, &canon_root, &p) {
            candidates.push((name.to_string(), safe_file));
        }
    }
    let scip_dir = root.join(".scip");
    if !crate::detect::is_path_ignored(&canon_root, ".scip") {
        if let Some(safe_dir) = crate::path_guards::confined_dir_under(root, &canon_root, &scip_dir)
        {
            if let Ok(rd) = fs::read_dir(&safe_dir) {
                let mut sub: Vec<_> = rd.flatten().map(|e| e.path()).collect();
                sub.sort();
                for p in sub {
                    let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                        continue;
                    };
                    let rel = format!(".scip/{fname}");
                    if crate::detect::is_path_ignored(&canon_root, &rel) {
                        continue;
                    }
                    let lower = fname.to_ascii_lowercase();
                    if !(lower.ends_with(".scip")
                        || lower.ends_with(".scip.json")
                        || lower.ends_with(".json"))
                    {
                        continue;
                    }
                    if let Some(safe_file) =
                        crate::path_guards::confined_file_under(&safe_dir, &canon_root, &p)
                    {
                        candidates.push((rel, safe_file));
                    }
                }
            }
        }
    }

    let mut all_units = Vec::new();
    let mut covered = HashSet::new();
    let mut warnings = Vec::new();
    for (rel, path) in candidates {
        let bytes = match crate::path_guards::read_bounded_bytes(
            &path,
            crate::detect::MAX_MULTIMODAL_BYTES,
        ) {
            Ok(b) => b,
            Err(e) => {
                warnings.push(format!("skipping SCIP file '{rel}': {e}"));
                continue;
            }
        };
        let index = match decode_scip_auto(&bytes) {
            Ok(idx) => idx,
            Err(e) => {
                warnings.push(format!("skipping malformed SCIP file '{rel}': {e}"));
                continue;
            }
        };
        let units = scip_to_extracted_units(&index);
        for u in &units {
            covered.insert(u.source_file.clone());
        }
        all_units.extend(units);
    }

    Ok(ScipDiscovery {
        units: all_units,
        covered,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Tiny protobuf encoder used strictly in tests for binary round-trip verification.
    fn enc_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn enc_tag(field: u32, wire: u8, out: &mut Vec<u8>) {
        enc_varint(((field as u64) << 3) | u64::from(wire), out);
    }

    fn enc_bytes_field(field: u32, data: &[u8], out: &mut Vec<u8>) {
        enc_tag(field, 2, out);
        enc_varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    fn enc_string_field(field: u32, s: &str, out: &mut Vec<u8>) {
        enc_bytes_field(field, s.as_bytes(), out);
    }

    fn enc_varint_field(field: u32, v: u64, out: &mut Vec<u8>) {
        enc_tag(field, 0, out);
        enc_varint(v, out);
    }

    fn enc_packed_i32_field(field: u32, vals: &[i32], out: &mut Vec<u8>) {
        let mut packed = Vec::new();
        for &v in vals {
            enc_varint(v as u32 as u64, &mut packed);
        }
        enc_bytes_field(field, &packed, out);
    }

    fn encode_test_index() -> Vec<u8> {
        let mut index = Vec::new();

        // Metadata with ToolInfo
        let mut tool = Vec::new();
        enc_string_field(1, "rust-analyzer", &mut tool);
        enc_string_field(2, "0.3.2000", &mut tool);
        let mut meta = Vec::new();
        enc_varint_field(1, 0, &mut meta);
        enc_bytes_field(2, &tool, &mut meta);
        enc_string_field(3, "file:///workspace/demo", &mut meta);
        enc_bytes_field(1, &meta, &mut index);

        // Document
        let mut doc = Vec::new();
        enc_string_field(1, "src/auth.rs", &mut doc);
        enc_string_field(4, "rust", &mut doc);

        // Occurrence 1: definition (packed range)
        let mut occ1 = Vec::new();
        enc_packed_i32_field(1, &[9, 4, 15], &mut occ1);
        enc_string_field(
            2,
            "rust-analyzer cargo demo 0.1.0 auth/Verifier#verify().",
            &mut occ1,
        );
        enc_varint_field(3, SYMBOL_ROLE_DEFINITION as u64, &mut occ1);
        enc_packed_i32_field(7, &[9, 0, 18, 1], &mut occ1);
        // Add an unknown 32-bit fixed field (field 99, wire 5) to verify wire-type skipping!
        enc_tag(99, 5, &mut occ1);
        occ1.extend_from_slice(&0x1234_5678_u32.to_le_bytes());
        enc_bytes_field(2, &occ1, &mut doc);

        // Occurrence 2: reference inside occ1's enclosing span (unpacked range)
        let mut occ2 = Vec::new();
        enc_varint_field(1, 12, &mut occ2);
        enc_varint_field(1, 8, &mut occ2);
        enc_varint_field(1, 16, &mut occ2);
        enc_string_field(
            2,
            "rust-analyzer cargo demo 0.1.0 crypto/hash().",
            &mut occ2,
        );
        enc_varint_field(3, SYMBOL_ROLE_READ_ACCESS as u64, &mut occ2);
        // Add an unknown 64-bit fixed field (field 98, wire 1) to verify wire-type skipping!
        enc_tag(98, 1, &mut occ2);
        occ2.extend_from_slice(&0xdead_beef_cafe_babe_u64.to_le_bytes());
        enc_bytes_field(2, &occ2, &mut doc);

        // SymbolInformation with is_implementation, is_type_definition, is_reference
        let mut sym = Vec::new();
        enc_string_field(
            1,
            "rust-analyzer cargo demo 0.1.0 auth/Verifier#verify().",
            &mut sym,
        );
        enc_varint_field(4, 26, &mut sym); // Method
        enc_string_field(5, "verify", &mut sym);

        let mut rel_impl = Vec::new();
        enc_string_field(
            1,
            "rust-analyzer cargo demo 0.1.0 auth/AuthTrait#verify().",
            &mut rel_impl,
        );
        enc_varint_field(3, 1, &mut rel_impl); // is_implementation = true
        enc_bytes_field(3, &rel_impl, &mut sym);

        let mut rel_typed = Vec::new();
        enc_string_field(
            1,
            "rust-analyzer cargo demo 0.1.0 auth/Token#",
            &mut rel_typed,
        );
        enc_varint_field(4, 1, &mut rel_typed); // is_type_definition = true
        enc_bytes_field(3, &rel_typed, &mut sym);

        enc_bytes_field(3, &sym, &mut doc);
        enc_bytes_field(2, &doc, &mut index);
        index
    }

    #[test]
    fn binary_scip_protobuf_roundtrip_emits_all_four_edges() {
        let raw = encode_test_index();
        let idx = decode_scip_binary(&raw).unwrap();
        assert_eq!(idx.metadata.tool_name, "rust-analyzer");
        assert_eq!(idx.documents.len(), 1);
        let doc = &idx.documents[0];
        assert_eq!(doc.relative_path, "src/auth.rs");
        assert_eq!(doc.occurrences.len(), 2);
        assert_eq!(doc.occurrences[0].start_line_one_based(), 10);
        assert_eq!(doc.occurrences[1].start_line_one_based(), 13);

        let units = scip_to_extracted_units(&idx);
        assert_eq!(units.len(), 1);
        let u = &units[0];
        assert_eq!(u.tier, "scip");
        let rels: HashSet<&str> = u.edges.iter().map(|e| e.relation.as_str()).collect();
        assert!(rels.contains("scip_def"));
        assert!(rels.contains("scip_ref"));
        assert!(rels.contains("scip_impl"));
        assert!(rels.contains("scip_typed"));
        assert!(u
            .edges
            .iter()
            .all(|e| e.confidence == Confidence::Extracted));
    }

    #[test]
    fn json_scip_decoding_emits_edges() {
        let json = r#"{
            "metadata": { "toolInfo": { "name": "scip-typescript", "version": "0.3.0" } },
            "documents": [{
                "relativePath": "web/app.ts",
                "language": "typescript",
                "occurrences": [
                    { "range": [0, 0, 10], "symbol": "scip-ts npm app 1.0.0 App#run().", "symbolRoles": 1 },
                    { "range": [2, 4, 9], "symbol": "scip-ts npm app 1.0.0 db/query().", "symbolRoles": 8 }
                ],
                "symbols": [{
                    "symbol": "scip-ts npm app 1.0.0 App#run().",
                    "displayName": "run",
                    "relationships": [
                        { "symbol": "scip-ts npm app 1.0.0 Runnable#run().", "isImplementation": true },
                        { "symbol": "scip-ts npm app 1.0.0 Result#", "isTypeDefinition": true }
                    ]
                }]
            }]
        }"#;
        let idx = decode_scip_auto(json.as_bytes()).unwrap();
        let units = scip_to_extracted_units(&idx);
        assert_eq!(units.len(), 1);
        let rels: HashSet<&str> = units[0].edges.iter().map(|e| e.relation.as_str()).collect();
        assert!(rels.contains("scip_def"));
        assert!(rels.contains("scip_ref"));
        assert!(rels.contains("scip_impl"));
        assert!(rels.contains("scip_typed"));
    }

    #[test]
    fn rejects_truncated_and_invalid_wire_type() {
        assert!(decode_scip_binary(&[0x0a, 0x20, 0x01]).is_err());
        // Wire type 3 (deprecated group start) rejected cleanly
        assert!(decode_scip_binary(&[(1 << 3) | 3]).is_err());
    }
}

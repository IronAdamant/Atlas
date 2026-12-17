//! Shared graph and extraction types for `atlas` (Schema v1, pure `std` CSR multigraph).

use std::collections::{BTreeMap, HashMap};

use crate::velum::json::JsonValue;
use crate::velum::os_tools::ToolLedgerEntry;

pub const GRAPH_SCHEMA_VERSION: u32 = 1;
pub const VELUM_EXPECTED_STAMP: &str =
    "352250cb82fbb047a5ade911cf73ff6a960dd879fd8d386ddd45530fc0599aa8";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    Ambiguous = 0,
    Inferred = 1,
    Extracted = 2,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Extracted => "EXTRACTED",
            Self::Inferred => "INFERRED",
            Self::Ambiguous => "AMBIGUOUS",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "EXTRACTED" => Self::Extracted,
            "AMBIGUOUS" => Self::Ambiguous,
            _ => Self::Inferred,
        }
    }

    pub fn default_score(self) -> f64 {
        match self {
            Self::Extracted => 1.0,
            Self::Inferred => 0.75,
            Self::Ambiguous => 0.40,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NodeKind {
    Module,
    File,
    Class,
    Struct,
    Trait,
    Interface,
    Function,
    Method,
    Variable,
    Constant,
    Table,
    View,
    Trigger,
    Index,
    Query,
    Resource,
    DataSource,
    Heading,
    Document,
    Package,
    Workflow,
    Rationale,
    Adr,
    McpServer,
    CobolProgram,
    CobolParagraph,
    CobolCopybook,
    External,
    Concept,
}

impl NodeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::File => "file",
            Self::Class => "class",
            Self::Struct => "struct",
            Self::Trait => "trait",
            Self::Interface => "interface",
            Self::Function => "function",
            Self::Method => "method",
            Self::Variable => "variable",
            Self::Constant => "constant",
            Self::Table => "table",
            Self::View => "view",
            Self::Trigger => "trigger",
            Self::Index => "index",
            Self::Query => "query",
            Self::Resource => "resource",
            Self::DataSource => "data_source",
            Self::Heading => "heading",
            Self::Document => "document",
            Self::Package => "package",
            Self::Workflow => "workflow",
            Self::Rationale => "rationale",
            Self::Adr => "adr",
            Self::McpServer => "mcp_server",
            Self::CobolProgram => "cobol_program",
            Self::CobolParagraph => "cobol_paragraph",
            Self::CobolCopybook => "cobol_copybook",
            Self::External => "external",
            Self::Concept => "concept",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "module" => Self::Module,
            "file" => Self::File,
            "class" => Self::Class,
            "struct" => Self::Struct,
            "trait" => Self::Trait,
            "interface" => Self::Interface,
            "function" => Self::Function,
            "method" => Self::Method,
            "variable" => Self::Variable,
            "constant" => Self::Constant,
            "table" => Self::Table,
            "view" => Self::View,
            "trigger" => Self::Trigger,
            "index" => Self::Index,
            "query" => Self::Query,
            "resource" => Self::Resource,
            "data_source" => Self::DataSource,
            "heading" => Self::Heading,
            "document" => Self::Document,
            "package" => Self::Package,
            "workflow" => Self::Workflow,
            "rationale" => Self::Rationale,
            "adr" => Self::Adr,
            "mcp_server" => Self::McpServer,
            "cobol_program" => Self::CobolProgram,
            "cobol_paragraph" => Self::CobolParagraph,
            "cobol_copybook" => Self::CobolCopybook,
            "external" => Self::External,
            _ => Self::Concept,
        }
    }

    pub fn is_code_symbol(&self) -> bool {
        matches!(
            self,
            Self::Module
                | Self::Class
                | Self::Struct
                | Self::Trait
                | Self::Interface
                | Self::Function
                | Self::Method
                | Self::CobolProgram
                | Self::CobolParagraph
                | Self::CobolCopybook
        )
    }

    pub fn is_non_code_modal(&self) -> bool {
        matches!(
            self,
            Self::Table
                | Self::View
                | Self::Trigger
                | Self::Index
                | Self::Query
                | Self::Resource
                | Self::DataSource
                | Self::Heading
                | Self::Document
                | Self::Package
                | Self::Workflow
                | Self::Rationale
                | Self::Adr
                | Self::McpServer
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RawNode {
    pub canonical_id: String,
    pub label: String,
    pub kind: NodeKind,
    pub language: String,
    pub source_file: String,
    pub source_line: u32,
    pub confidence: Confidence,
    pub rationale: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RawEdge {
    pub src_canonical: String,
    pub tgt_canonical: String,
    pub relation: String,
    pub confidence: Confidence,
    pub confidence_score: f64,
    pub weight: f64,
    pub context: String,
    pub source_file: String,
    pub source_location: String,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RawHyperedge {
    pub id: String,
    pub label: String,
    pub member_canonicals: Vec<String>,
    pub relation: String,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ExtractedUnit {
    pub source_file: String,
    pub content_sha256: String,
    pub language: String,
    pub tier: String,
    pub nodes: Vec<RawNode>,
    pub edges: Vec<RawEdge>,
    pub hyperedges: Vec<RawHyperedge>,
    pub unresolved_calls: Vec<(String, String, String)>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AtlasNode {
    pub id: u32,
    pub canonical_id: String,
    pub label: String,
    pub kind: NodeKind,
    pub language: String,
    pub source_file: String,
    pub source_line: u32,
    pub repo: String,
    pub community: Option<u32>,
    pub centrality: f64,
    pub is_god_node: bool,
    pub confidence: Confidence,
    pub rationale: Option<String>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AtlasEdge {
    pub id: u32,
    pub src: u32,
    pub tgt: u32,
    pub relation: String,
    pub confidence: Confidence,
    pub confidence_score: f64,
    pub weight: f64,
    pub context: String,
    pub source_file: String,
    pub source_location: String,
    pub also_seen: Vec<String>,
    pub metadata: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Hyperedge {
    pub id: String,
    pub label: String,
    pub node_ids: Vec<u32>,
    pub relation: String,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CommunityInfo {
    pub id: u32,
    pub label: String,
    pub signature: String,
    pub members: Vec<u32>,
    pub cohesion: f64,
    pub internal_edges: usize,
    pub external_edges: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SurprisingEdge {
    pub edge_id: u32,
    pub src_canonical: String,
    pub tgt_canonical: String,
    pub relation: String,
    pub score: f64,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SuggestedQuestion {
    pub family: String,
    pub question: String,
    pub anchor_nodes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiffImpactReport {
    pub base_ref: String,
    pub head_ref: String,
    pub changed_files: Vec<String>,
    pub affected_nodes: Vec<String>,
    pub affected_communities: Vec<(u32, String)>,
    pub touched_god_nodes: Vec<String>,
    pub growing_god_nodes: Vec<(String, usize, usize)>,
    pub cross_modal_links: Vec<(String, String, String)>,
    pub cross_repo_links: Vec<(String, String, String)>,
    pub warnings: Vec<String>,
}

impl DiffImpactReport {
    pub fn to_json(&self) -> JsonValue {
        let to_arr = |v: &[String]| -> JsonValue {
            JsonValue::Array(v.iter().cloned().map(JsonValue::Str).collect())
        };
        let comms = JsonValue::Array(
            self.affected_communities
                .iter()
                .map(|(id, lbl)| {
                    JsonValue::object(vec![
                        ("id", JsonValue::Int(*id as i64)),
                        ("label", JsonValue::Str(lbl.clone())),
                    ])
                })
                .collect(),
        );
        let growing = JsonValue::Array(
            self.growing_god_nodes
                .iter()
                .map(|(id, before, after)| {
                    JsonValue::object(vec![
                        ("node", JsonValue::Str(id.clone())),
                        ("degree_before", JsonValue::Int(*before as i64)),
                        ("degree_after", JsonValue::Int(*after as i64)),
                    ])
                })
                .collect(),
        );
        let triples = |v: &[(String, String, String)]| -> JsonValue {
            JsonValue::Array(
                v.iter()
                    .map(|(a, r, b)| {
                        JsonValue::object(vec![
                            ("source", JsonValue::Str(a.clone())),
                            ("relation", JsonValue::Str(r.clone())),
                            ("target", JsonValue::Str(b.clone())),
                        ])
                    })
                    .collect(),
            )
        };
        JsonValue::object(vec![
            ("base_ref", JsonValue::Str(self.base_ref.clone())),
            ("head_ref", JsonValue::Str(self.head_ref.clone())),
            ("changed_files", to_arr(&self.changed_files)),
            ("affected_nodes", to_arr(&self.affected_nodes)),
            ("affected_communities", comms),
            ("touched_god_nodes", to_arr(&self.touched_god_nodes)),
            ("growing_god_nodes", growing),
            ("cross_modal_links", triples(&self.cross_modal_links)),
            ("cross_repo_links", triples(&self.cross_repo_links)),
            ("warnings", to_arr(&self.warnings)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct AtlasGraph {
    pub schema_version: u32,
    pub repo_name: String,
    pub built_at_ms: i64,
    pub head_sha: Option<String>,
    pub nodes: Vec<AtlasNode>,
    pub edges: Vec<AtlasEdge>,
    pub hyperedges: Vec<Hyperedge>,
    pub communities: Vec<CommunityInfo>,
    pub id_to_idx: HashMap<String, u32>,
    pub out_offsets: Vec<u32>,
    pub out_edges: Vec<u32>,
    pub in_offsets: Vec<u32>,
    pub in_edges: Vec<u32>,
    pub unresolved_calls: Vec<(String, String, String)>,
    pub tool_ledger: Vec<ToolLedgerEntry>,
}

impl Default for AtlasGraph {
    fn default() -> Self {
        Self::new("default")
    }
}

impl AtlasGraph {
    pub fn new(repo_name: impl Into<String>) -> Self {
        Self {
            schema_version: GRAPH_SCHEMA_VERSION,
            repo_name: repo_name.into(),
            built_at_ms: now_ms(),
            head_sha: None,
            nodes: Vec::new(),
            edges: Vec::new(),
            hyperedges: Vec::new(),
            communities: Vec::new(),
            id_to_idx: HashMap::new(),
            out_offsets: vec![0],
            out_edges: Vec::new(),
            in_offsets: vec![0],
            in_edges: Vec::new(),
            unresolved_calls: Vec::new(),
            tool_ledger: Vec::new(),
        }
    }

    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    pub fn out_edge_ids(&self, node: u32) -> &[u32] {
        let idx = node as usize;
        if idx + 1 >= self.out_offsets.len() {
            return &[];
        }
        let s = self.out_offsets[idx] as usize;
        let e = self.out_offsets[idx + 1] as usize;
        &self.out_edges[s..e]
    }

    pub fn in_edge_ids(&self, node: u32) -> &[u32] {
        let idx = node as usize;
        if idx + 1 >= self.in_offsets.len() {
            return &[];
        }
        let s = self.in_offsets[idx] as usize;
        let e = self.in_offsets[idx + 1] as usize;
        &self.in_edges[s..e]
    }

    pub fn degree(&self, node: u32) -> usize {
        self.out_edge_ids(node).len() + self.in_edge_ids(node).len()
    }

    pub fn rebuild_csr(&mut self) {
        let n = self.nodes.len();
        self.id_to_idx.clear();
        for (i, node) in self.nodes.iter_mut().enumerate() {
            node.id = i as u32;
            self.id_to_idx.insert(node.canonical_id.clone(), i as u32);
        }
        let mut out_deg = vec![0usize; n];
        let mut in_deg = vec![0usize; n];
        for (eid, edge) in self.edges.iter_mut().enumerate() {
            edge.id = eid as u32;
            if (edge.src as usize) < n && (edge.tgt as usize) < n {
                out_deg[edge.src as usize] += 1;
                in_deg[edge.tgt as usize] += 1;
            }
        }
        self.out_offsets = vec![0u32; n + 1];
        self.in_offsets = vec![0u32; n + 1];
        for i in 0..n {
            self.out_offsets[i + 1] = self.out_offsets[i] + out_deg[i] as u32;
            self.in_offsets[i + 1] = self.in_offsets[i] + in_deg[i] as u32;
        }
        let total_out = *self.out_offsets.last().unwrap_or(&0) as usize;
        let total_in = *self.in_offsets.last().unwrap_or(&0) as usize;
        self.out_edges = vec![0u32; total_out];
        self.in_edges = vec![0u32; total_in];
        let mut out_pos = self.out_offsets[..n].to_vec();
        let mut in_pos = self.in_offsets[..n].to_vec();
        for edge in &self.edges {
            let s = edge.src as usize;
            let t = edge.tgt as usize;
            if s < n && t < n {
                self.out_edges[out_pos[s] as usize] = edge.id;
                out_pos[s] += 1;
                self.in_edges[in_pos[t] as usize] = edge.id;
                in_pos[t] += 1;
            }
        }
    }
}

pub fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#![forbid(unsafe_code)]
//! Atlas: zero-dependency, pure-`std` Rust multi-modal & cross-repo knowledge graph compiler.

pub mod velum;

pub mod types;

// Track 3A: CSR Multigraph Core, Cache, Clustering, Analytics, Dedup, Shrink Guards, Query, Impact, Global
pub mod analytics;
pub mod cache;
pub mod cluster;
pub mod dedup;
pub mod global;
pub mod graph;
pub mod impact;
pub mod query;
pub mod shrink;

// Track 3B: Corpus Detection, SCIP, Mem-Harness Layer-0, Polyglot/COBOL/Structured/Multimodal Extraction, Resolution, Semantic Pass
pub mod detect;
pub mod extract_cobol;
pub mod extract_code;
pub mod extract_multimodal;
pub mod extract_structured;
pub mod mem_harness;
pub mod resolve;
pub mod scip;
pub mod semantic;

// Track 3C: Exports, HEAD-Move Refresh & Hooks, Opt-In Watch, PR Triage, MCP Server, CLI
pub mod cli;
pub mod export_formats;
pub mod export_html;
pub mod export_report;
pub mod hooks;
pub mod mcp;
pub mod prs;
pub mod watch;

#![forbid(unsafe_code)]
//! Atlas: zero-dependency, pure-`std` Rust multi-modal & cross-repo knowledge graph compiler.

pub mod velum;

pub mod types;

// Track 3A: CSR Multigraph Core, Clustering, Analytics, Dedup, Shrink Guards, Query, Impact, Global
pub mod analytics;
pub mod build_jobs;
pub mod build_lock;
pub mod build_state;
pub mod cluster;
pub mod dedup;
pub mod git_exec;
pub mod global;
pub mod graph;
pub mod impact;
pub mod mcp_safety;
pub mod path_guards;
pub mod project_root;
pub mod query;
pub mod ready;
pub mod rust_extract;
pub mod rust_extract_helpers;
pub mod rust_extract_items;
pub mod rust_lexer;
pub mod rust_precision;
pub mod shrink;
pub mod warm;
pub mod warm_cache;
pub mod warm_staleness;

// Track 3B: Corpus Detection, SCIP, Mem-Harness Layer-0, Polyglot/COBOL/Structured/Multimodal Extraction, Resolution
pub mod detect;
pub mod extract_cobol;
pub mod extract_code;
pub mod extract_multimodal;
pub mod extract_structured;
pub mod mem_harness;
pub mod resolve;
pub mod scip;

// Track 3C: Exports, HEAD-Move Refresh & Hooks, Opt-In Watch, PR Triage, MCP Server, CLI
pub mod cli;
pub mod export_formats;
pub mod export_html;
pub mod export_report;
pub mod hooks;
pub mod mcp;
pub mod prs;
pub mod watch;

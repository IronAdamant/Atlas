# Atlas - Agent Guide

Single-file reference for AI coding agents working in or integrating with `Atlas` (`v0.1.1`, `GRAPH_SCHEMA_VERSION = 1`).

## Purpose & Suite Role

Atlas is **Mem-Harness Backend #13**: the deterministic, zero-dependency, pure-`std` multi-modal and cross-repo architectural knowledge graph compiler with SCIP decoding, 12 Tier-1 code lexers, COBOL/DB2/CICS extraction, Leiden/Louvain community detection, parallel CSR Brandes centrality, 3-tier deduplication with 6 fail-closed guards, shrink guards, and 11 offline visual/graph exports.

- **Single-owner boundary:** Atlas owns `.atlas/` (or `<ATLAS_DIR>/<folder>-<16-hex-sha256>/` when `ATLAS_DIR` is absolute: `atlas.bin`, optional `graph.json`, `build-state.json`, pruned `backups/`, exports), `~/.atlas/global-graph.bin`, cross-modal architecture linking (code <-> SQL/Terraform/COBOL/Markdown/PDF/workflows), Leiden subsystems, God Nodes, Surprising Connections, local offline `diff_impact`, offline PR conflict matrices, and visual exports.
- **What Atlas MUST NOT duplicate or mutate:**
  - **Hard zero-overlap with `stele`, `wikifier`, `chisel`:** Under `ATLAS_MEM_HARNESS_MODE=1` (default `true`), `atlas-mcp` MUST NEVER expose or invoke `def`, `callers`, `callees`, `outline`, `importers`, `tests`, `import_cycles`, `affected`, or `atlas_*` equivalents (`FORBIDDEN_OVERLAP_TOOLS` in `src/mcp.rs`).
  - **Zero foreign writes:** `src/mem_harness.rs` reads `stele`, `wikifier`, `.stele-context`, `.libellus`, and `mnema` strictly read-only.
  - **No `PreToolUse` hooks:** `atlas hook install` installs strictly 4 detached Git hooks (`post-commit`, `post-checkout`, `post-merge`, `post-rewrite`).
  - Never duplicates long-term semantic memory (`mnema`), task/plan/coordination state (`libellus`, `trammel`, `hub`, `relatum`), verification/claims (`probatio`, `adsertio`), stamps/signatures (`sigillum`), or runtime monitoring (`vigil`).
- **Authority documents:** [SPEC.md](SPEC.md) is the normative specification for binary formats (`ATLS`, `GFY1`), CSR schema, dedup/shrink guards, and MCP zero-overlap contracts.

## Architecture & Module Map

### Binaries & Library Root (`src/`)
- `src/lib.rs` - Library root (`#![forbid(unsafe_code)]`), exposes `velum`, `types`, and all 26 Atlas modules.
- `src/main.rs` - `atlas` CLI binary entrypoint (`#![forbid(unsafe_code)]`).
- `src/bin/atlas_mcp.rs` - `atlas-mcp` MCP stdio / optional HTTP server binary (`#![forbid(unsafe_code)]`).

### Embedded Velum Core (`src/velum/`, 38 `.rs` files - DO NOT EDIT!)
- `src/velum/*.rs` - Verbatim 38-file copy of `Velum/src/velum_core/` (`v0.3.6`) pinned to stamp `b69971e0c5502ac9048d9025aab92a94e30da5690e5231939d9045734ce78e6d` (`VELUM_EXPECTED_STAMP` in `src/types.rs`, verified by `tests/velum_copy.rs` and `velum embed-check src/velum`).

### Core Graph, Clustering, Analytics, Dedup, Shrink, Query & Global (`src/`)
- `src/types.rs` - `GRAPH_SCHEMA_VERSION = 1`, `VELUM_EXPECTED_STAMP`, `Confidence` (`Extracted`/`Inferred`/`Ambiguous`), 29 `NodeKind` variants, `AtlasNode`, `AtlasEdge`, `Hyperedge`, `CommunityInfo`, `AtlasGraph`, `ExtractedUnit`, `DiffImpactReport`.
- `src/graph.rs` - `u32` CSR multigraph builder, deterministic node/edge ordering, atomic `b"ATLS"` + CRC32C binary codec (`encode_atlas_bin`, `save_atlas_bin`, `load_atlas_bin`), canonical JSON codec, `atomic_write_bytes`.
- `src/build_jobs.rs` & `src/build_state.rs` - Build cost estimation (`files`, `seconds`, `memory_mb`, `disk_mb`), PID-liveness-checked cross-process single-flight `build.lock` / `build-state.json`, `BuildCoordinator`, and `atlas_build` / first-read background build lifecycle.
- `src/cluster.rs` - Deterministic Leiden + integer-indexed Louvain (`0.5x` `AMBIGUOUS` edge attenuation, `--exclude-hubs`, internally connected refinement, 2-pass oversized/low-cohesion splitting, 64-bit XOR topology hashing, greedy 1-to-1 max-Jaccard cross-build ID stability, `.sig` strict-majority `SigLabelCache`).
- `src/analytics.rs` - Thread-scoped `std::thread::scope` CSR Brandes betweenness (`BRANDES_EXACT_LIMIT = 1000`, `BRANDES_PIVOT_SAMPLES = 100`), God Nodes, `find_surprising_connections`, 5-family round-robin `generate_questions`.
- `src/dedup.rs` - 3-tier deduplication (Stage 0 exact ID, Pass 1 NFKC+casefold exact label entropy `>= 2.5`, Pass 2 128-perm Mersenne-prime MinHash/LSH + Jaro-Winkler + Damerau-Levenshtein + `+5.0` same-community boost, Pass 3 optional tie-breaker) with ALL 6 fail-closed guards enforced over full Union-Find component pair closure (`check_component_merge_guards`) + acronym-CamelCase splitting.
- `src/shrink.rs` - Fail-closed shrink guard (`MAX_NODE_DROP_RATIO = 0.40`, `MAX_EDGE_DROP_RATIO = 0.50`, bypassed only by `--force`), tier-scoped incremental merge, AST ghost folding, unverified-shrink auto-requeue, dated pre-overwrite backups.
- `src/query.rs` - Token-budgeted `query_subgraph` (trigram/IDF + fuzzy fallback + hub-transit blocking), 256-path weakest-hop `shortest_path`, `explain_concept`.
- `src/impact.rs` - Cross-modal & cross-repo `cross_impact` (with interface dispatch/override propagation) and offline local Git `diff_impact` + God-Node growth audit.
- `src/global.rs` - `~/.atlas/global-graph.bin` / `.json`: `<repo>::<canonical_id>` prefixing, unprefixed external stubs, `same_type_as` drift linking, `cross_repo_calls` resolution over `unresolved_calls`, `global_query`.

### Detection, Extraction, Resolution & Semantic Pass (`src/`)
- `src/detect.rs` - `git ls-files` corpus discovery (honouring `.gitignore`, `.git/info/exclude`, and global excludes) + fallback walk, `.atlasignore`/`.atlasrc`, 3-stage sensitive/binary/PEM filter with `skipped_sensitive` count, symlink-escape refusal, independent linked-worktree resolution (`resolve_root_repo`), deterministic early-stop on `max_files`.
- `src/scip.rs` - Pure-`std` protobuf wire decoder (`0`/`1`/`2`/`5`, packed & unpacked `range`) + SCIP JSON decoder (`scip_def`, `scip_ref`, `scip_impl`, `scip_typed`).
- `src/mem_harness.rs` - Strictly read-only Layer-0 `stele` + `wikifier` ingestion and `.stele-context` + `.libellus` + optional `mnema` learning overlay (`hot`, `dead_end`, `stale`, `decided`).
- `src/extract_code.rs` - Pluggable `Extractor` trait + 12 Tier-1 lexers (Rust, Python, TS/JS/TSX + Vue/Svelte/Astro `<script>`, Go, Java, C/C++, C#, Swift, Kotlin, Ruby, PHP, UTF-8-safe Bash) + inline `NOTE:`/`WHY:`/`RATIONALE:` & `ADR`/`RFC` citations + embedded SQL/ORM refs + `unresolved_calls`.
- `src/extract_cobol.rs` - Fixed (cols 7-72) & free-format COBOL/DB2/CICS (`PROGRAM-ID` incl. multi-line & quoted, `COPY`, static/dynamic `CALL`, `PERFORM`, inline `PARA. EXIT.`, DB2 `.dcl` + `EXEC SQL` with `WITH` CTE exclusion, `EXEC CICS` with `WORKING-STORAGE VALUE` resolution, guarded `is_free_format` for fixed-format `*>`, rationale).
- `src/extract_structured.rs` - Markdown (headings, frontmatter, `[[wikilinks]]`, root-confined symlink-blocking `velum`-redacted `get_section`), SQL DDL/DML + optional read-only `psql`, secret-redacted Terraform/HCL, env-keys-only MCP configs, package manifests & GitHub Actions workflows.
- `src/extract_multimodal.rs` - Pure-`std` `.docx`/`.xlsx`/`.pdf` via `velum::deflate` (zip-bomb capped) + optional `pdftotext` fallback + 5-state `ToolLedgerEntry` probes (`pdftotext`, `whisper`, `yt-dlp`, `gws`).
- `src/resolve.rs` - `LanguageResolver`, strict path/receiver-typed call resolution, 5-language `dispatches_to` (Rust traits, Go structural interfaces, TS/Java `implements`, Python ABC), cross-file/cross-modal linking, `read_text_lossy` for non-UTF-8 (Latin-1) files, `extract_repository` / `extract_repository_with_report`.

### Exports, Freshness, PR Triage, MCP, CLI & Tests (`src/`, `tests/`)
- `src/export_report.rs` - 14-section `GRAPH_REPORT.md` + APFS/case-collision-safe `export_wiki`.
- `src/export_html.rs` - Zero-CDN XSS-escaped `graph.html` (Canvas 2D, Andrew's monotone-chain convex hulls, theme toggle, search, inspector, overlay rings), automatic `> 5,000`-node / `force_gfy1` `GFY1` binary Canvas 2D mode, `callflow.html` (`C_UNASSIGNED` isolated), `GRAPH_TREE.html`.
- `src/export_formats.rs` - Obsidian Vault (YAML frontmatter, Dataview hubs, `.obsidian/graph.json`, `.atlas-obsidian-manifest.json`), JSON Canvas 1.0, GraphML, strict XML 1.0 SVG (`&#183;`), Cypher, `push_neo4j` / `push_falkordb` with `ToolLedgerEntry` + dry-run mode.
- `src/hooks.rs` - `<1ms` HEAD-move `check_staleness`, single-flight `refresh_if_stale`, 4 detached Git hooks (`post-commit`, `post-checkout`, `post-merge`, `post-rewrite`, 600s timeout, `nice -n 19`, zero `PreToolUse`), `.gitattributes` merge driver.
- `src/watch.rs` - Strictly opt-in debounced `watch_repo` with inode-race-safe lockfile and contention queue draining.
- `src/prs.rs` - Pure-data offline `analyze_pr_conflicts` (zero `gh` or network calls).
- `src/mcp.rs` - `AtlasMcpHandler` (15 tools incl. `atlas_build`, 6 resources, `ATLAS_MEM_HARNESS_MODE=1` zero-overlap guard, 8-project LRU cache, first-read background build, `behind_commits`/`analysed_at`/`analysed_commit`, compact JSON + `<stored-data>` fencing, stdio + optional `--http <addr>` loopback-guarded transport).
- `src/cli.rs` - 20 CLI subcommands (each handling `--help` without side effects; `build` refuses single files) + extended `ready --json` (`state`, `behind_commits`, `analysed_at`, `analysed_commit`, `fix`, `fix_shell`, `build`, `hooks`, `tool_ledger`).
- `tests/` - `zero_deps.rs` (3), `velum_copy.rs` (1), `npm_versions.rs` (1), `integration.rs` (7), `end_to_end.rs` (7), `adversarial_samples.rs` (8).

## Hard Invariants

1. **Zero external crates:** `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]` empty, no `[target.*]`, `Cargo.lock == 1` (`atlas`). Enforced by `tests/zero_deps.rs`.
2. **No unsafe code:** `#![forbid(unsafe_code)]` on `src/lib.rs`, `src/main.rs`, `src/bin/atlas_mcp.rs`.
3. **Rust 1.83 MSRV:** Pinned via `rust-toolchain.toml` (`1.83.0`) and `Cargo.toml` (`rust-version = "1.83"`).
4. **Verbatim Velum core:** Never edit `src/velum/*.rs`. Stamp must match `VELUM_EXPECTED_STAMP = "b69971e0c5502ac9048d9025aab92a94e30da5690e5231939d9045734ce78e6d"` (`tests/velum_copy.rs`).
5. **Mem-Harness zero-overlap:** `ATLAS_MEM_HARNESS_MODE=1` (default-on) enforces `validate_zero_overlap` so `FORBIDDEN_OVERLAP_TOOLS` are never exposed in `tools/list` (calling an unexposed tool returns JSON-RPC `-32004` `unknown tool`; direct `call_tool` calls return `ErrorClass::PolicyDenied`).
6. **Fail-closed dedup & shrink safety:**
   - All 6 false-merge guards (`distinct_file_homonym`, `incompatible_node_kind`, `cross_language_homonym`, `low_entropy_or_short`, `version_or_numeric_suffix`, `antonym_polarity`) MUST hold across full component pair closure prior to every Union-Find merge.
   - `guard_save_graph` MUST refuse `> 40%` node drop or `> 50%` edge drop unless `force == true`.
7. **Export & MCP confinement:**
   - `atlas_get_section` confines paths inside `project_dir`, refuses symlinks and `..`, and redacts via `velum::privacy::redact`.
   - `atlas_export` confines `out_dir` to relative paths inside `project_dir` (refusing absolute paths and `..`).
   - All HTML/SVG/GraphML exports are zero-CDN, XSS-escaped, and strict XML 1.0 compliant.
   - Every MCP read output and resource is fenced with `<stored-data>`.
8. **House style:** Docs use Australian spelling (`canonicalise`, `normalise`, `licence`, `serialise`) and plain ASCII (no em-dashes).

## CLI & MCP Summary

- **CLI (20 subcommands):** `build`, `refresh`, `query`, `path`, `explain`, `communities`, `god-nodes`, `surprises`, `questions`, `cross-impact`, `diff-impact`, `global` (`build`|`query`), `prs`, `export`, `hook` (`install`|`uninstall`|`status`), `watch`, `ready`, `mcp`, `version`, `help`.
- **MCP (`atlas-mcp`, 15 tools + 6 resources):**
  - Tools: `atlas_build`, `atlas_query_subgraph`, `atlas_shortest_path`, `atlas_explain_concept`, `atlas_communities`, `atlas_god_nodes`, `atlas_surprises`, `atlas_questions`, `atlas_hyperedges`, `atlas_get_section`, `atlas_cross_impact`, `atlas_diff_impact`, `atlas_global_query`, `atlas_export`, `atlas_graph_stats`.
  - Resources: `atlas://report`, `atlas://stats`, `atlas://god-nodes`, `atlas://surprises`, `atlas://audit`, `atlas://questions`.

## Build, Lint & Test Commands

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

Verified receipt: `149/149` tests green (`122` unit + `8` adversarial + `7` end-to-end + `7` integration + `1` `npm_versions` + `1` `velum_copy` + `3` `zero_deps`), `0` clippy warnings (Windows + Linux), `Cargo.lock == 1` package.

## Gotchas & Safety Notes

- **Transitive dedup safety:** Never bypass `check_component_merge_guards` when adding new dedup passes; pairwise checks alone allow bridging two distinct-language or distinct-file homonyms through an unknown-language intermediary.
- **Linked git worktrees:** Each linked worktree resolves to its own checkout directory (`detect::resolve_root_repo`), gets its own keyed store under absolute `ATLAS_DIR`, and builds/diffs its own files and `HEAD`.
- **Strict XML 1.0 in SVG/GraphML:** Never emit HTML-only named entities (such as `&middot;`) inside `<?xml version="1.0"?>` exports; use numeric character references (`&#183;`).
- **Updating embedded Velum:** Copy all 38 files from a tagged `Velum/src/velum_core/`, update `VELUM_EXPECTED_STAMP` in `src/types.rs`, and verify with both `cargo test --locked` and `velum embed-check src/velum`.

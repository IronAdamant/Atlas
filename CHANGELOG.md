# Changelog

## Unreleased

### Security
- **A tool marked read-only could empty any file the server may write.** `atlas_diff_impact`
  (and `atlas diff-impact`) handed `base_ref` and `head_ref` to `git diff` unchecked, so a
  "revision" such as `--output=<path>` was taken by git as an option and the named file was
  truncated, also on a server started with `--readonly`. Both names are now checked before git
  sees them: a name that is empty, starts with `-`, holds a control character or is longer than
  256 bytes is refused; `git rev-parse --verify --end-of-options <name>^{commit}` must find one
  commit; and only the commit ids it prints are handed to `git diff`, after `--end-of-options`,
  with `--no-ext-diff --no-textconv`. A bad name is answered as `invalid_params` and says which
  argument to correct. Needs git 2.30 or later (for `--end-of-options` in `rev-parse`).
  Tests: `diff_impact_refuses_a_revision_that_is_a_git_option_and_writes_no_file`
  (`tests/end_to_end.rs`, the review's own call against the real server) and
  `local_git_diff_impact_works_on_unpushed_repo` (`src/impact.rs`).

### Graph
- **Strict call resolution and god-node hygiene (`src/extract_code.rs`, `src/resolve.rs`, `src/analytics.rs`):** Calls now resolve by explicit module/type path and receiver type (tracking Rust `self`, struct fields, parameter types, and `let` bindings, plus multi-line `use` imports). Method calls on unknown receivers, Rust macros (`cfg!`, `matches!`), attributes (`#[cfg(...)]`), and ambiguous bare names are no longer linked to arbitrary definitions with the same name; they are counted in `unresolved_calls`. Document headings are excluded from god nodes.
- **Readable communities and distinct labels (`src/cluster.rs`, `src/analytics.rs`):** Singletons and tiny clusters fold into their strongest connected neighbor or a single `Other / Unlinked` remainder; community counts obey a scaled ceiling (`sqrt(N)`, clamped to `[8, 64]`); colliding labels are disambiguated with distinguishing tokens so every community label is unique. Suggested questions now print the community label and ID instead of Rust `Option` debug output (`Some(23)`).
- **Safe deduplication, definition placement, and `.stele-context` preservation (`src/dedup.rs`, `src/graph.rs`, `src/extract_cobol.rs`, `src/mem_harness.rs`, `src/resolve.rs`):** Deduplication now refuses to merge functions/methods across distinct owners, names, bodies, definition lines, or files (preventing merges such as `install_hooks` + `uninstall_hooks` and `Sha256::compress` + `Sha1::compress`). Node tie-breaking prefers definitions (`defines` edges, non-reference sites) over COBOL/SQL use-site references. In-tree `.stele-context` reference rows no longer cause source files to be skipped.
- **Line-heuristic parsing fixes and honest tier name (`src/extract_code.rs`, `src/extract_cobol.rs`, `src/extract_structured.rs`, `src/extract_multimodal.rs`):** Multi-line Rust `fn`/`impl`/`trait` headers keep their calls; nested `fn`s use a scope stack so they no longer end the outer function; multi-line strings (double-quoted, raw `r#"..."#`, triple-quoted) no longer emit phantom functions; inline SQL extraction scans string literals (including multi-line queries) rather than comments. Extraction tier is now `"line_heuristics"` while old `"ast"` tier graphs remain readable on input.
- **Query answers, MCP descriptions, and unreachable model pass removal (`src/query.rs`, `src/mcp.rs`, `src/lib.rs`):** `explain_concept` returns `found: false` with `why_empty` for missing symbols; `query_subgraph` packs compact JSON strictly within `max_chars`, prioritizes code edges over document links, and reports hub boundaries under `expansion_stopped_at_hubs` rather than `blocked_hubs`. Existing read tool descriptions state when to call them and array parameters declare `items`. Removed the unreachable LLM semantic pass (`src/semantic.rs`) that shelled out to `claude`/`curl` and opened Ollama TCP connections.

## 0.1.1 (2026-12-15)

### Windows Adversarial Hardening Fixes
- **`src/detect.rs`, `src/extract_structured.rs` & `src/export_formats.rs` (Windows path confinement, NTFS junctions & device stems):** Hardened corpus discovery, live section reading, and exports against Windows path traversal, NTFS junctions, and reserved device names (`CON`, `NUL`, `AUX`, `PRN`, `COM*`, `LPT*`).
- **`src/mcp.rs`, `src/prs.rs` & `src/semantic.rs` (fast repo root & env forwarding):** Improved Windows repository root resolution and cleared-environment forwarding for optional OS tools.
- **`src/cli.rs` (Contract 1 `ready --json`):** Hardened `atlas ready --json` contract parity on Windows.

## 0.1.0 (2026-12-14)

Initial clean-room, zero-dependency, pure-`std` Rust release (`rust-version = "1.83"`, `#![forbid(unsafe_code)]`, `Cargo.lock == 1` package, `GRAPH_SCHEMA_VERSION = 1`, embedded `Velum` core stamp `4cd19e258ff4f44440be2073f1c88e53e89a7644d1610590716f32e80b831aae`).

### Core Engine, Extraction & Surfaces
- **CSR Graph, Cache & Persistence:** Deterministic `u32` CSR multigraph (`b"ATLS"` + CRC32C binary & canonical JSON), checkout-portable `$atlas-root$` extraction cache, fail-closed shrink guards (`>40%` node / `>50%` edge drop refusal + dated backups), and cross-repo `~/.atlas/global-graph.bin` (`same_type_as`, `cross_repo_calls`).
- **Multi-Modal Extraction:** Pure-`std` SCIP binary protobuf & JSON decoder; 12 Tier-1 code lexers + Vue/Svelte/Astro `<script>` + 5-language `dispatches_to`; fixed/free-format COBOL/DB2/CICS; Markdown (root-confined `velum`-redacted `get_section`), SQL, Terraform/HCL, MCP configs, manifests, GitHub Actions; zip-bomb-capped `.docx`/`.xlsx`/`.pdf` via `velum::deflate`; read-only Layer-0 `stele`/`wikifier` & `.stele-context`/`.libellus`/`mnema` overlay adapter; optional 9-backend semantic LLM pass with `<untrusted_source>` fencing and SSRF-pinned `curl -K -`.
- **Analytics, Dedup & Queries:** Deterministic Leiden/Louvain clustering (64-bit XOR topology hashing, max-Jaccard ID stability, `.sig` labels), parallel CSR Brandes betweenness centrality, God Nodes, Surprising Connections, 5-family round-robin Suggested Questions, 3-tier deduplication with all 6 fail-closed guards, token-budgeted hub-blocked `query_subgraph`, 256-path weakest-hop `shortest_path`, `cross_impact`, offline local Git `diff_impact` + God-Node growth audit, and `prs` subsystem conflict matrix.
- **Exports, Freshness & MCP:** 11 export formats (`report`, `html`, automatic `>5,000`-node zero-CDN `gfy1`, `callflow`, `tree`, `wiki`, `obsidian`, `canvas`, `graphml`, `svg`, `cypher` + `push_neo4j`/`push_falkordb` dry-run), `<1ms` HEAD-move `check_staleness`, 4 deterministic detached Git hooks (zero `PreToolUse`), opt-in debounced `watch`, `atlas` CLI (20 subcommands), and `atlas-mcp` (15 non-overlapping tools, 6 resources, `ATLAS_MEM_HARNESS_MODE=1` zero-overlap guard, 8-project LRU cache, `<stored-data>` fencing, optional loopback-guarded `--http`).

### Pre-Release Adversarial Hardening Fixes
- **`src/dedup.rs` (transitive Union-Find cross-language/file guard bypass):** Tracked component members inside `UnionFind` and enforced full cross-component pair closure (`check_component_merge_guards`) before every union so bridging two distinct-language or distinct-file homonyms via an unknown/empty-file node is refused fail-closed.
- **`src/dedup.rs` (acronym-CamelCase antonym blindness):** Updated `split_ident_tokens` to split `prev_upper && is_upper && next_is_lower` boundaries (`IOEncoderService`/`IODecoderService`, `HTTPRequestHandler`/`HTTPResponseHandler`) so Guard 6 (`antonym_polarity`) catches acronym-prefixed antonym pairs.
- **`src/extract_cobol.rs` & `src/detect.rs` (real enterprise COBOL/DB2/CICS idioms):** Added multi-line (`PROGRAM-ID.\n COTRTLIC.`) and quoted (`Program-ID. "joinsql".`) `PROGRAM-ID` extraction, `WORKING-STORAGE VALUE` literal resolution for `EXEC CICS` `PROGRAM`/`MAP` arguments, DB2 DCLGEN `.dcl` copybook + `EXEC SQL DECLARE` support, `WITH` CTE exclusion in `parse_exec_sql`, inline `PARA. EXIT.` labels, and fixed-format column-7 `*>` comment guarding in `is_free_format`.
- **`src/resolve.rs` (silent drop of real non-UTF-8 source files):** Switched source reading to `read_text_lossy` so real Latin-1 source files (for example in `db2-samples`) are extracted cleanly instead of silently dropped.
- **`src/export_formats.rs` (invalid XML 1.0 entity in SVG):** Replaced HTML entity `&middot;` in `export_svg` with XML 1.0 numeric entity `&#183;` so `graph.svg` parses cleanly under strict XML/SVG parsers.
- **`src/export_html.rs` (Mermaid unassigned subgraph `C0` collision):** Emitted distinct `subgraph C_UNASSIGNED[` for unassigned nodes (`cid = -1`) in `export_callflow_html` instead of colliding with community `C0`.
- **`src/extract_code.rs` & `src/detect.rs` (Bash UTF-8 mojibake & monorepo `max_files` early-stop):** Fixed `expand_shell_vars` to iterate Unicode `chars()` instead of casting raw bytes, and added deterministic early-stop at `max_files` in `detect::walk_dir` for bounded monorepo scans.

### Verification
- `132/132` tests passing (`114` unit + `8` `adversarial_samples` + `6` `integration` + `1` `velum_copy` SHA-256 stamp + `3` `zero_deps`), `0` clippy warnings, `Cargo.lock == 1` package.

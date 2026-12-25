# Atlas

**A fast, deterministic architectural map of your code, databases, infrastructure, documentation, and multi-repo systems -- built for both humans and AI assistants.**

When you drop into a large codebase -- especially one mixing Rust or TypeScript services with SQL schemas, Terraform modules, Markdown design docs, GitHub workflows, or legacy COBOL/DB2 programs -- searching one file at a time with `grep` is like exploring a city through a keyhole. AI coding assistants burn huge token budgets opening dozens of files just to figure out which subsystems exist, which "God Node" files hold the whole system together, and what breaks across a database table or another repository when a change lands.

Atlas compiles your entire workspace into one compact, self-contained knowledge graph in seconds, without running heavy background file watchers or requiring a single third-party package.

## Why It Matters (Plain English)

Think of Atlas like a **cartographer's topographic survey of your software estate**:

- **Sees across boundaries, not just one language:** Atlas connects application code (12 mainstream languages plus COBOL/DB2/CICS) directly to SQL tables, Terraform resources, CI workflows, Markdown ADRs, Word/Excel/PDF design docs, and sibling repositories.
- **Surfaces the load-bearing structure immediately:** Community detection automatically groups your codebase into cohesive subsystems, highlights the highest-centrality "God Nodes", calls out surprising cross-subsystem bridges, and generates structured architectural audit questions.
- **Explains blast radius before you merge:** Ask what changes locally (`diff-impact`), what ripples across SQL/Terraform/COBOL (`cross-impact`), or which pull requests collide in the same subsystem from a local JSON file (`prs --input`), all 100% offline.
- **Refuses to corrupt your map silently:** Strict 6-guard deduplication stops Atlas from falsely merging two unrelated `Config` structs in different files or antonym pairs like `Encoder`/`Decoder`. Fail-closed shrink guards refuse to overwrite a healthy graph if an interrupted scan suddenly loses more than 40% of nodes or 50% of edges.
- **Stays fresh without burning CPU:** Instead of an always-on background watcher chewing through laptop battery, Atlas checks whether Git `HEAD` moved in under a millisecond and refreshes on demand (or via lightweight Git hooks).
- **Exports everywhere with zero cloud CDNs:** Generate a 14-section `GRAPH_REPORT.md`, an interactive offline `graph.html` (auto-switching to binary `GFY1` rendering above 5,000 nodes), an Obsidian Vault, JSON Canvas, SVG, GraphML, Cypher, or a static subsystem wiki -- all from one zero-dependency binary.

### Everyday Examples

- **Onboarding onto an unfamiliar system:** Run `atlas build .` and `atlas export --format report` to get an instant map of subsystems, God Nodes, surprising cross-modal links, and top architecture questions.
- **Pre-merge impact review on an offline branch:** Run `atlas diff-impact --base main --head HEAD` to see which subsystems your uncommitted/local commits touch and whether any God Node is growing dangerously.
- **Mapping a legacy mainframe alongside modern services:** Index AWS CardDemo or DB2 COBOL programs together with SQL schemas and Markdown specs so an assistant can trace an `EXEC SQL` table or `EXEC CICS` program link end-to-end.

---

## Technical Reference

> **AI coding agents:** Read [AGENTS.md](AGENTS.md) first for the single-file module map, Mem-Harness zero-overlap guard, 6 dedup guards, shrink guards, MCP schemas, and exact build/lint/test commands.

### Overview & Guarantees

Atlas (`v0.1.1`, `GRAPH_SCHEMA_VERSION = 1`) is a clean-room, zero-dependency, pure-`std` Rust multi-modal and cross-repo knowledge graph compiler shipping two binaries: `atlas` (CLI) and `atlas-mcp` (MCP stdio / optional HTTP server). It runs 100% locally with zero network or model calls.

- **Zero external dependencies:** `[dependencies]`, `[dev-dependencies]`, and `[build-dependencies]` are all empty; `Cargo.lock` contains strictly `1` package (`atlas`).
- **Memory-safe & portable:** `#![forbid(unsafe_code)]` on every crate root (`lib.rs`, `main.rs`, `atlas_mcp.rs`); Rust `1.83` (`edition = "2021"`). MIT licence.
- **Verified Velum core:** Embeds `Velum/src/velum_core/` (`v0.3.6`) verbatim at `src/velum/` (38 `.rs` files) and verifies its SHA-256 stamp (`b69971e0c5502ac9048d9025aab92a94e30da5690e5231939d9045734ce78e6d`) in `tests/velum_copy.rs`.
- **Deterministic builds:** Canonical node sorting, integer-indexed CSR adjacency, and atomic `b"ATLS"` + CRC32C binary serialisation produce bit-identical `atlas.bin` output across repeated runs.

### Architecture, Extraction & Algorithms

- **Corpus detection & per-project storage (`src/detect.rs`, `src/hooks.rs`, `src/build_jobs.rs`):**
  - Inside a Git repository, asks `git ls-files -z --cached --others --exclude-standard` so `.gitignore`, `.git/info/exclude`, and global `core.excludesFile` are all honoured automatically alongside `.atlasignore` and `.atlasrc`.
  - Enforces 3-stage sensitive/binary/PEM filtering (reporting `skipped_sensitive` in build summaries), symlink-escape refusal, nested-worktree exclusion, deterministic early-stop at `--max-files`, and lossy non-UTF-8 fallback (`read_text_lossy`).
  - Treats each linked git worktree as its own checkout (own files, own `HEAD`, own graph).
  - Keys absolute `ATLAS_DIR` stores by `<folder>-<16-hex-sha256>` so one external store directory never serves another project's graph; writes compact `atlas.bin` by default (`--json-graph` opts into `graph.json`) and prunes binary backups to the 2 most recent copies.
- **Multi-modal extraction stack (`src/scip.rs`, `src/extract_code.rs`, `src/extract_cobol.rs`, `src/extract_structured.rs`, `src/extract_multimodal.rs`, `src/mem_harness.rs`, `src/resolve.rs`):**
  - **SCIP:** Pure-`std` protobuf wire decoder (wire types `0`/`1`/`2`/`5`, packed and unpacked `range`) + SCIP JSON decoder emitting `scip_def`, `scip_ref`, `scip_impl`, `scip_typed` (`Confidence::Extracted`).
  - **12 line-heuristic code extractors (`tier: "line_heuristics"`):** Rust, Python, TypeScript/JavaScript/TSX (plus Vue/Svelte/Astro `<script>` blocks), Go, Java, C/C++, C#, Swift, Kotlin, Ruby, PHP, and Bash (with UTF-8-safe variable expansion), plus inline `NOTE:`/`WHY:`/`RATIONALE:` & `ADR-NNNN`/`RFC-NNNN` citations, string-literal SQL/ORM refs, strict path/receiver-typed call resolution (macros, unknown receivers, and ambiguous bare names are counted in `unresolved_calls` rather than wired to arbitrary same-named methods), and 5-language interface dispatch resolution (`dispatches_to` for Rust traits, Go structural interfaces, TS/Java `implements`, Python ABC).
  - **Enterprise COBOL / DB2 / CICS:** Fixed (cols 7-72) and free-format COBOL, multi-line & quoted `PROGRAM-ID`, `COPY`, static/dynamic `CALL`, `PERFORM`, DB2 DCLGEN `.dcl` & `EXEC SQL` (with `WITH` CTE exclusion so CTEs never pollute `NodeKind::Table`), and `EXEC CICS` with `WORKING-STORAGE VALUE` literal resolution. Definitions stay anchored at their definition site rather than COBOL use sites.
  - **Structured & office formats:** Markdown (headings, frontmatter, `[[wikilinks]]`, root-confined symlink-blocking `velum`-redacted `get_section`; headings are excluded from god nodes), SQL DDL/DML + optional read-only `psql`, secret-redacted Terraform/HCL, env-keys-only MCP configs, package manifests & GitHub Actions workflows, and pure-`std` `.docx`/`.xlsx`/`.pdf` via `velum::deflate` (zip-bomb capped) with honest 5-state `ToolLedgerEntry` probes (`pdftotext`, `whisper`, `yt-dlp`, `gws`).
  - **Read-only Layer-0 Mem-Harness adapter:** Ingests existing `stele` / `wikifier` indices and `.stele-context` / `.libellus` / `mnema` learning overlays (`hot`, `dead_end`, `stale`, `decided`) strictly read-only without skipping direct source extraction.
- **Graph analytics, deduplication & shrink guards (`src/graph.rs`, `src/cluster.rs`, `src/analytics.rs`, `src/dedup.rs`, `src/shrink.rs`):**
  - **Readable Leiden + Louvain clustering:** Canonical ordering, `0.5x` `AMBIGUOUS` edge attenuation, optional `--exclude-hubs`, singleton/tiny-cluster folding into connected neighbours or a single `Other / Unlinked` remainder, scaled community ceiling (`sqrt(N)` clamped to `[8, 64]`), disambiguated unique labels, 64-bit XOR topology hashing, and max-Jaccard cross-build community ID stability.
  - **Parallel CSR Brandes centrality:** Thread-scoped `std::thread::scope` exact betweenness (`<= 1000` nodes) and 100-pivot approximation (`> 1000` nodes), God Node detection (excluding document headings), Surprising Connections, and 5-family round-robin Suggested Questions (`god_node_risk`, `cross_community_bridge`, `ambiguous_edge`, `isolated_rationale`, `cross_modal_dependency`).
  - **Bounded 3-tier dedup + fail-closed guards:** Exact-ID resolution, bounded Pass-1 NFKC+casefold exact label matching (avoiding `O(K^2)` blowups on homonym buckets and capping guard-block samples while keeping exact counts), and 128-perm MinHash/LSH + Jaro-Winkler + Damerau-Levenshtein, enforcing full cross-component Union-Find pair closure across all guards so distinct functions/owners/lines/bodies are never merged.
  - **Shrink guards:** Refuses saving a graph whose node count drops `> 40%` or edge count drops `> 50%` unless `--force` is passed, writing dated binary backups pruned to 2 copies.
- **Queries, impact, global graph & 11 exports (`src/query.rs`, `src/impact.rs`, `src/global.rs`, `src/prs.rs`, `src/export_report.rs`, `src/export_html.rs`, `src/export_formats.rs`):**
  - Compact `max_chars`-bounded `query_subgraph` with `expansion_stopped_at_hubs` and `why_empty`; `explain_concept` returning `found: false` + `why_empty` when missing; 256-path weakest-hop `shortest_path`; checked `cross_impact` (erroring on unknown targets); local offline `diff_impact` with strict `rev-parse --verify --end-of-options` revision validation + God-Node growth audit; `~/.atlas/global-graph.bin` (`same_type_as`, `cross_repo_calls`); offline `prs --input` conflict matrix.
  - Exports: `report` (14-section `GRAPH_REPORT.md`), `html` (zero-CDN Canvas 2D with convex hulls and overlay rings), `gfy1` (automatic `> 5,000`-node zero-CDN binary Canvas 2D), `callflow` (Mermaid+SVG with isolated `C_UNASSIGNED`), `tree`, `wiki` (APFS/case-collision-safe), `obsidian` (frontmatter + Dataview + manifest), `canvas` (JSON Canvas 1.0), `graphml`, `svg` (strict XML 1.0), `cypher` (plus dry-run `push_neo4j` / `push_falkordb`).

### Measured Performance (Field-Report Large Rust Workspace, ~400k LOC)

Measured on a scratch snapshot of the 1,845-indexable-file (~400k-LOC) workspace from a field report using `target/release/atlas`:

| Metric | Before (v0.1.1 field report) | After (current) | Change |
| --- | --- | --- | --- |
| Build wall time | 289 s | 163 s | 1.8x faster |
| Peak memory (RSS) | >= 3,891 MB (3.8+ GB) | 687 MB | 5.7x lower |
| Store disk footprint | 502 MB (`atlas.bin` 97 MB + `graph.json` 219 MB + `cache/` ~186 MB) | 55.5 MB (`atlas.bin` only) | 9.0x smaller |
| Nodes / Edges | 149,812 / 214,816 | 47,025 / 147,487 | Ignores `.git/info/exclude` & fixes false edges |
| Communities | 111,412 (~75% singletons) | 64 (0 singletons, all distinct labels) | Readable map |
| False god nodes (`any`, `cfg`, `is_empty`, `starts_with`, `as_str`, headings) | Top god nodes (`any` deg 710, `cfg` deg 452) | 0 (all gone) | Real core types & files |

### CLI Quickstart (20 Subcommands)

```sh
# Build the repository graph (writes atlas.bin; add --json-graph for graph.json)
atlas build . --json

# Refresh only if Git HEAD moved (<1ms staleness check)
atlas refresh . --if-stale

# Query a token-budgeted architectural subgraph or weakest-hop path
atlas query "payment ledger" --max-nodes 24 --max-chars 12000
atlas path "src/api.rs::submit" "sql::ledger_entries" --max-depth 6
atlas explain "AuthMiddleware"

# Inspect subsystems, God Nodes, surprising bridges, and audit questions
atlas communities --limit 20
atlas god-nodes --limit 15
atlas surprises --limit 20
atlas questions --limit 15

# Cross-modal impact, local offline git diff audit, and offline PR conflict matrix
atlas cross-impact "sql::customers" --max-hops 3
atlas diff-impact --base HEAD~1 --head HEAD
atlas prs --input prs.json

# Multi-repo global knowledge graph (~/.atlas/global-graph.bin)
atlas global build ../Velum ../Mnema ../Atlas
atlas global query "privacy redaction"

# Export reports, interactive offline HTML, Obsidian vault, SVG, Cypher, etc.
atlas export --format report
atlas export --format html
atlas export --format all --out .atlas/exports

# Deterministic Git hooks (zero PreToolUse hooks), opt-in watch, readiness & MCP
atlas hook install
atlas hook status --json
atlas ready --json
atlas mcp --readonly
```

All 20 CLI subcommands: `build`, `refresh`, `query`, `path`, `explain`, `communities`, `god-nodes`, `surprises`, `questions`, `cross-impact`, `diff-impact`, `global` (`build`|`query`), `prs`, `export`, `hook` (`install`|`uninstall`|`status`), `watch`, `ready`, `mcp`, `version`, `help`.

### MCP Server (`atlas-mcp`)

Run `atlas-mcp [--repo <path>] [--readonly] [--http <addr>]` (or `atlas mcp`). Exposes strictly **15 non-overlapping tools** and **6 resources**, backed by an 8-project LRU graph cache (`MAX_CACHED_PROJECTS = 8`), per-checkout keyed stores, automatic background build on first read (when not `--readonly`), inline refresh or `behind_commits`/`analysed_at`/`analysed_commit` staleness metadata when behind `HEAD`, and automatic `<stored-data>` prompt-injection fencing. HTTP mode (`--http 127.0.0.1:4290`) serves `POST /mcp` and `GET /health` with loopback `HostGuard`.

#### MCP Tool Inventory (15 Tools)

| Tool | Access | Purpose | Key Parameters |
| --- | --- | --- | --- |
| `atlas_build` | Write | Build or refresh the graph (or return cost estimate first); waits up to `wait_seconds` and joins any running build for the same checkout | `project_dir?`, `wait_seconds?`, `estimate_only?`, `force?` |
| `atlas_query_subgraph` | Read | Compact `max_chars`-bounded architectural subgraph query with hub-boundary stopping | `query`, `project_dir?`, `max_nodes?`, `max_chars?`, `fuzzy?` |
| `atlas_shortest_path` | Read | 256-path weakest-hop shortest architectural path between two concepts/entities | `source`, `target`, `project_dir?`, `max_depth?` |
| `atlas_explain_concept` | Read | Explain a concept/subsystem with neighbourhood, community, rationale, and optional attached memories (`found: false` + `why_empty` if missing) | `query`, `project_dir?`, `attached_memories?` |
| `atlas_communities` | Read | List readable Leiden/Louvain subsystems with cohesion, edge counts, and optional member drill-down | `project_dir?`, `community_id?`, `limit?` |
| `atlas_god_nodes` | Read | List high-centrality God Nodes ranked by CSR Brandes betweenness and degree (excludes doc headings) | `project_dir?`, `limit?` |
| `atlas_surprises` | Read | Return surprising cross-community and cross-modal architectural bridges | `project_dir?`, `limit?` |
| `atlas_questions` | Read | Return 5-family round-robin architectural audit questions | `project_dir?`, `limit?` |
| `atlas_hyperedges` | Read | List multi-entity semantic or transactional hyperedges | `project_dir?`, `limit?` |
| `atlas_get_section` | Read | Root-confined, symlink-blocking, privacy-redacted Markdown heading section reader | `file`, `heading`, `project_dir?` |
| `atlas_cross_impact` | Read | Cross-modal (code <-> SQL/Terraform/ADR/COBOL) and cross-repo blast radius with interface dispatch propagation (errors on unknown targets) | `targets?`, `target?`, `max_hops?`, `project_dir?` |
| `atlas_diff_impact` | Read | Local Git diff subsystem impact and God-Node growth audit with checked revisions (100% offline) | `base_ref?`, `head_ref?`, `files?`, `project_dir?` |
| `atlas_global_query` | Read | Query cross-repo global knowledge graph (`same_type_as`, `cross_repo_calls`) | `query`, `repo?`, `limit?`, `global_graph_path?` |
| `atlas_export` | Write | Export graph artifacts (`report`..`cypher` or `all`) confined inside `project_dir` | `format`, `out_dir?`, `project_dir?` |
| `atlas_graph_stats` | Read | Graph metrics, modality counts, HEAD-move staleness, and 5-state `tool_ledger` | `project_dir?` |

#### MCP Resources (6)

| URI | MIME Type | Description |
| --- | --- | --- |
| `atlas://report` | `text/markdown` | 14-section executive architecture report (`GRAPH_REPORT.md`) |
| `atlas://stats` | `application/json` | Graph metrics, modality counts, staleness status, and `tool_ledger` |
| `atlas://god-nodes` | `application/json` | High-centrality hub and bridge nodes across communities |
| `atlas://surprises` | `application/json` | Unexpected cross-community and cross-modal bridges |
| `atlas://audit` | `application/json` | Local git diff impact, God-Node growth, and unresolved call audit |
| `atlas://questions` | `application/json` | 5-family round-robin architectural review questions |

MCP client configuration:

```json
{
  "mcpServers": {
    "atlas": {
      "command": "atlas-mcp",
      "args": ["--repo", "."]
    }
  }
}
```

### Inside IronAdamant / Mem-Harness (Backend #13 -- Zero Overlap)

Atlas is **Mem-Harness Backend #13** (macro-architecture, cross-modal code/SQL/Terraform/COBOL/doc linking, Leiden communities, Brandes God Nodes, cross-repo global graph, and visual exports):

- **Hard zero-overlap guard (`ATLAS_MEM_HARNESS_MODE=1`, default-on):** `atlas-mcp` refuses to expose or execute single-repo symbol-navigation tools (`def`, `callers`, `callees`, `outline`, `importers`, `tests`, `import_cycles`, `affected` and their `atlas_*` variants), which belong strictly to `stele`, `wikifier`, and `chisel`.
- **Read-only Layer-0 & overlay discipline:** Atlas reads `stele`/`wikifier`/`.stele-context`/`.libellus`/`mnema` artifacts strictly read-only, never mutates foreign stores, and installs zero `PreToolUse` hooks.

### Install, Build, Lint & Test

Pre-built binaries (`atlas`, `atlas-mcp`) for Linux, macOS, and Windows (x64 and arm64) with `SHA256SUMS` are published on the GitHub Releases page. Or build from source with Rust `1.83`:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
```

Verified suite: `149/149` tests passing (`122` unit + `8` adversarial + `7` end-to-end + `7` integration + `1` `npm_versions` + `1` `velum_copy` SHA-256 stamp + `3` zero-dependency checks), `0` clippy warnings (Windows + Linux), `Cargo.lock == 1` package.

### Credits & Inspiration

Velum, Mnema, and Atlas draw architectural ideas, retrieval/memory/graph concepts, and production design inspiration from **[Uteke](https://github.com/codecoradev/uteke)** (`codecoradev/uteke`) and **[Graphify](https://github.com/Graphify-Labs/graphify)** (`Graphify-Labs/graphify`). Velum, Mnema, and Atlas are clean-room, zero-dependency, pure-`std` Rust implementations under the MIT licence.

### Licence

MIT. See [LICENSE](LICENSE).

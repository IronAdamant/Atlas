# Atlas Specification

Version 1 (`v0.1.1`, `GRAPH_SCHEMA_VERSION = 1`). Normative contract for `atlas` and `atlas-mcp`.

## 1. Crate & Security Invariants

1. **Zero external dependencies:** `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]` empty; no `[target.*]` dependencies; `Cargo.lock` contains strictly 1 package (`atlas`).
2. **Memory safety:** `#![forbid(unsafe_code)]` on all crate roots (`src/lib.rs`, `src/main.rs`, `src/bin/atlas_mcp.rs`).
3. **Pinned Velum core:** `src/velum/` is a verbatim 38-file copy of `Velum/src/velum_core/` (`v0.3.6`) matching SHA-256 stamp `b69971e0c5502ac9048d9025aab92a94e30da5690e5231939d9045734ce78e6d`.
4. **Determinism:** Given identical repository inputs and options, graph construction (`encode_atlas_bin`) produces bit-identical output.

## 2. CSR Multigraph Schema & Binary Formats (`types.rs`, `graph.rs`, `export_html.rs`)

- **Graph model:** Dense `u32`-indexed directed multigraph with forward and reverse CSR offset/adjacency arrays (`out_offsets`, `out_edges`, `in_offsets`, `in_edges`), 29 `NodeKind` variants, 3-tier `Confidence` (`EXTRACTED = 1.0`, `INFERRED = 0.75`, `AMBIGUOUS = 0.40`), `Hyperedge` records, Leiden `CommunityInfo`, `unresolved_calls`, and 5-state `tool_ledger`.
- **Binary snapshot (`atlas.bin`, `ATLS`):** 4-byte magic `b"ATLS"` + schema version (`1`) + binary-encoded deterministic graph payload + trailing Castagnoli CRC32C checksum, persisted via atomic temp-write + rename (`atomic_write_bytes`).
- **Canonical JSON (`graph.json`, opt-in via `--json-graph`):** Order-preserving RFC 8259 JSON encoding of `AtlasGraph` via `velum::json`. Not written by default to bound disk usage.
- **Large-graph HTML binary payload (`GFY1`):** Automatically engaged when `node_count > 5000` (or `format = "gfy1"`). Embeds compact binary node/edge/community tables decoded client-side with vanilla JS `DataView` onto Canvas 2D with zero external CDN requests.
- **Global cross-repo graph (`~/.atlas/global-graph.bin`):** Repo-local nodes are prefixed `<repo>::<canonical_id>`; external package stubs stay unprefixed; cross-repo edges emit `same_type_as` and `cross_repo_calls`.

## 3. Detection, Extraction & Resolution (`detect.rs`, `scip.rs`, `extract_*.rs`, `resolve.rs`)

- **Corpus filtering:** Inside a Git repository, queries `git ls-files -z --cached --others --exclude-standard` so `.gitignore`, `.git/info/exclude`, and global `core.excludesFile` are all honoured, then applies `.atlasignore`, `.atlasrc`, 3-stage sensitive/binary/PEM exclusion (counting `skipped_sensitive`), symlink-escape refusal, nested-worktree exclusion, and deterministic early-stop at `max_files`. Linked git worktrees are treated as independent checkouts with their own files, `HEAD`, and store.
- **Encoding resilience:** Text extraction uses lossy UTF-8 decoding (`read_text_lossy`) so real non-UTF-8 (for example Latin-1) source files are indexed cleanly rather than silently dropped.
- **Modalities:**
  - SCIP binary protobuf (wire types `0`, `1`, `2`, `5`, packed/unpacked `range`) and SCIP JSON (`Confidence::Extracted`).
  - 12 line-heuristic code extractors (`tier = "line_heuristics"`, reading legacy `"ast"` on input) for Rust, Python, TS/JS/TSX + Vue/Svelte/Astro `<script>`, Go, Java, C/C++, C#, Swift, Kotlin, Ruby, PHP, Bash + strict path/receiver-typed call resolution + 5-language interface dispatch (`dispatches_to`).
  - Fixed (cols 7-72) and free-format COBOL/DB2/CICS (`PROGRAM-ID` incl. multi-line & quoted, `COPY`, `CALL`, `PERFORM`, DB2 `.dcl` + `EXEC SQL` with `WITH` CTE exclusion, `EXEC CICS` with `WORKING-STORAGE VALUE` literal resolution).
  - Markdown (`get_section` strictly root-confined, symlink-blocking, `velum::privacy::redact`-scrubbed), SQL DDL/DML, secret-redacted Terraform/HCL, env-keys-only MCP configs, package manifests, GitHub Actions workflows, and zip-bomb-capped `.docx`/`.xlsx`/`.pdf` via `velum::deflate`.
  - Strictly local and offline: zero network or LLM model calls.

## 4. Clustering & Analytics (`cluster.rs`, `analytics.rs`)

- **Leiden + Louvain:** Canonical ordering; `0.5x` weight attenuation on `AMBIGUOUS` edges; optional `--exclude-hubs` keeping stranded nodes attached to their strongest neighbour; Leiden refinement guaranteeing connected communities; 2-pass splitting on `max_community_size = 40` / `min_cohesion = 0.25`; 64-bit XOR topology hashing + greedy 1-to-1 max-Jaccard cross-build community ID stability; `.sig` strict-majority label cache.
- **Brandes betweenness:** Parallel `std::thread::scope` over deduplicated undirected CSR; exact for `N <= 1000`, 100-pivot approximation for `N > 1000`.
- **Audit outputs:** God Nodes ranked by centrality and degree; Surprising Connections scoring unexpected cross-community/cross-modal edges; 5-family round-robin Suggested Questions (`god_node_risk`, `cross_community_bridge`, `ambiguous_edge`, `isolated_rationale`, `cross_modal_dependency`).

## 5. 3-Tier Deduplication & 6 Fail-Closed Guards (`dedup.rs`)

Stages: (0) exact-ID total-order collision resolution (`Extracted > Inferred > Ambiguous`, code > concept, lexical), (1) NFKC + fixpoint casefold exact label match (Shannon entropy `>= 2.5`), (2) 128-perm Mersenne-prime MinHash/LSH + Jaro-Winkler + Damerau-Levenshtein + `+5.0` same-community boost, (3) optional tie-breaker callback.

Every Union-Find union MUST pass full cross-component pair closure (`check_component_merge_guards`) across ALL 6 guards:
1. `distinct_file_homonym`
2. `incompatible_node_kind`
3. `cross_language_homonym`
4. `low_entropy_or_short`
5. `version_or_numeric_suffix`
6. `antonym_polarity` (with acronym-CamelCase splitting)

## 6. Fail-Closed Shrink Guards (`shrink.rs`)

Before overwriting an existing `.atlas/atlas.bin`, `guard_save_graph` fails closed with `ShrinkError` if:
- node count drops by `> 40%` (`MAX_NODE_DROP_RATIO = 0.40`), or
- edge count drops by `> 50%` (`MAX_EDGE_DROP_RATIO = 0.50`),

unless `--force` (`force == true`) is explicitly passed. Pre-overwrite saves create dated backups.

## 7. Freshness, Hooks & Opt-In Watch (`hooks.rs`, `watch.rs`)

- **HEAD-move staleness (`check_staleness`):** Inspects `.git/HEAD` and ref mtimes against `.atlas/atlas.bin` in `<1ms` without invoking heavy scans.
- **Git hooks (`atlas hook install`):** Installs strictly 4 detached hooks (`post-commit`, `post-checkout`, `post-merge`, `post-rewrite`) running `atlas refresh --if-stale` (`nice -n 19`, `600s` timeout). Zero `PreToolUse` hooks.
- **Per-project store keying:** Absolute `ATLAS_DIR` resolves to `<ATLAS_DIR>/<folder>-<16-hex-sha256>/` so one store directory never serves another checkout or worktree. Relative or unset `ATLAS_DIR` resolves under `<repo_root>/`.
- **Backup pruning:** Dated pre-overwrite binary backups (`atlas-backup-YYYYMMDD-HHMMSS.bin`) are pruned to the 2 most recent copies (`MAX_BACKUPS = 2`).
- **Watch (`atlas watch`):** Strictly opt-in; debounced polling with inode-race-safe lockfile and contention queue draining.

## 8. MCP Zero-Overlap & Security Boundaries (`mcp.rs`, `build_jobs.rs`)

- **Exact surface:** 15 non-overlapping tools (`ATLAS_MCP_TOOL_NAMES`, including `atlas_build` and excluding network `atlas_pr_impact`) and 6 resources (`ATLAS_MCP_RESOURCE_URIS`), backed by an 8-project LRU cache (`MAX_CACHED_PROJECTS = 8`), first-read background builds, and `behind_commits`/`analysed_at`/`analysed_commit` staleness reporting.
- **Mem-Harness zero-overlap (`ATLAS_MEM_HARNESS_MODE=1`, default `true`):** Does not expose single-repo symbol-navigation tools (`def`, `callers`, `callees`, `outline`, `importers`, `tests`, `import_cycles`, `affected` and `atlas_*` variants); calling an unexposed tool returns JSON-RPC `-32004` (`unknown tool`).
- **Git revision safety:** Every revision passed to `atlas_diff_impact` / `atlas diff-impact` is checked against leading `-`, length, and control characters, resolved via `git rev-parse --verify --quiet --end-of-options <name>^{commit}`, and only full commit SHAs reach `git diff --no-ext-diff --no-textconv --end-of-options`.
- **Prompt fencing & confinement:** Every read tool result and resource passes through `velum::fence::fence_stored_data` (while `atlas_build` returns plain unfenced JSON). `atlas_get_section` and `atlas_export` enforce strict relative path confinement inside `project_dir` (refusing absolute paths, `..`, and symlinks). Optional `--http` transport enforces loopback `HostGuard` and `4 MiB` max body.

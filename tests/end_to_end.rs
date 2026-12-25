//! Tests that run the two real programs (`atlas`, `atlas-mcp`) against a scratch git repository,
//! the way an agent or a person meets them. Every test keeps its files and its graph store under
//! one temporary folder and removes it at the end.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use atlas::velum::crypto::id_hex;
use atlas::velum::json::JsonValue;

const ATLAS: &str = env!("CARGO_BIN_EXE_atlas");
const ATLAS_MCP: &str = env!("CARGO_BIN_EXE_atlas-mcp");

/// A scratch folder holding a repository (`repo/`), a store (`store/`) and whatever else a test
/// writes; removed when dropped.
struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("atlas-e2e-{tag}-{}", id_hex(6)));
        fs::create_dir_all(root.join("repo")).expect("create scratch repo folder");
        fs::create_dir_all(root.join("store")).expect("create scratch store folder");
        // An empty global git configuration of our own, so no test depends on the machine's.
        fs::write(root.join("gitconfig"), "").expect("write scratch git config");
        Self { root }
    }

    fn repo(&self) -> PathBuf {
        self.root.join("repo")
    }

    fn store(&self) -> PathBuf {
        self.root.join("store")
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.repo().join(rel);
        fs::create_dir_all(full.parent().expect("parent")).expect("create parent folders");
        fs::write(full, content).expect("write fixture file");
    }

    /// Runs git in the scratch repository with a fixed identity and our own configuration.
    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(self.repo())
            .args([
                "-c",
                "user.name=Atlas Test",
                "-c",
                "user.email=atlas@example.com",
                "-c",
                "core.autocrlf=false",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", self.root.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn commit_all(&self, message: &str) {
        self.git(&["add", "-A"]);
        self.git(&["commit", "-q", "-m", message]);
    }

    /// A repository with two commits: the second changes `src/a.rs`.
    fn two_commit_repo(&self) {
        self.git(&["init", "-q", "-b", "main"]);
        self.write("src/a.rs", "pub fn alpha() {}\n");
        self.write("src/b.rs", "pub fn beta() { crate::a::alpha(); }\n");
        self.commit_all("one");
        self.write("src/a.rs", "pub fn alpha() {}\npub fn gamma() {}\n");
        self.commit_all("two");
    }

    fn atlas_cmd(&self, program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.env("ATLAS_DIR", self.store())
            .env("GIT_CONFIG_GLOBAL", self.root.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&self.root);
        cmd
    }

    /// Runs `atlas <args>` with the scratch store.
    fn atlas(&self, args: &[&str]) -> Output {
        self.atlas_cmd(ATLAS)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run atlas")
    }

    /// Starts `atlas-mcp` for the scratch repository, sends the calls, closes its input and
    /// returns one parsed answer per call, in order.
    fn mcp(&self, server_args: &[&str], calls: &[(&str, JsonValue)]) -> Vec<JsonValue> {
        let mut child = self
            .atlas_cmd(ATLAS_MCP)
            .arg("--repo")
            .arg(self.repo())
            .args(server_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start atlas-mcp");
        {
            let stdin = child.stdin.as_mut().expect("atlas-mcp stdin");
            for (i, (tool, arguments)) in calls.iter().enumerate() {
                let request = JsonValue::object(vec![
                    ("jsonrpc", JsonValue::Str("2.0".into())),
                    ("id", JsonValue::Int(i as i64 + 1)),
                    ("method", JsonValue::Str("tools/call".into())),
                    (
                        "params",
                        JsonValue::object(vec![
                            ("name", JsonValue::Str((*tool).to_string())),
                            ("arguments", arguments.clone()),
                        ]),
                    ),
                ]);
                writeln!(stdin, "{}", request.to_json_string()).expect("write request");
            }
        }
        let out = child.wait_with_output().expect("wait for atlas-mcp");
        assert!(
            out.status.success(),
            "atlas-mcp failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let answers: Vec<JsonValue> = stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| JsonValue::parse(l).expect("an answer is one line of JSON"))
            .collect();
        assert_eq!(answers.len(), calls.len(), "one answer per call: {stdout}");
        answers
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn obj(entries: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::object(entries)
}

fn s(text: impl Into<String>) -> JsonValue {
    JsonValue::Str(text.into())
}

/// The text of a tool answer and whether it is an error. A call the server refuses outright
/// (a JSON-RPC error) counts as an error with the refusal's message.
fn answer_text(answer: &JsonValue) -> (String, bool) {
    if let Some(err) = answer.get("error") {
        let message = err
            .get("message")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        return (message, true);
    }
    let result = answer.get("result").expect("an answer has a result");
    let text = result
        .get("content")
        .and_then(JsonValue::as_array)
        .and_then(|items| items.first())
        .and_then(|item| item.get("text"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let is_error = result
        .get("isError")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    (text, is_error)
}

fn assert_ok(out: &Output, what: &str) {
    assert!(
        out.status.success(),
        "{what} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn path_str(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

// ---------------------------------------------------------------------------
// A tool marked read-only writes no file a caller names
// ---------------------------------------------------------------------------

const VICTIM_TEXT: &str = "twenty-five bytes of data";

#[test]
fn diff_impact_refuses_a_revision_that_is_a_git_option_and_writes_no_file() {
    let scratch = Scratch::new("refs");
    scratch.two_commit_repo();
    let repo = path_str(&scratch.repo());
    assert_ok(&scratch.atlas(&["build", &repo]), "atlas build");

    let victim = scratch.root.join("victim.txt");
    fs::write(&victim, VICTIM_TEXT).expect("write victim");
    let as_option = format!("--output={}", path_str(&victim));

    // The call a review found: on a read-only server it emptied the named file.
    for server_args in [&["--readonly"][..], &[][..]] {
        let answers = scratch.mcp(
            server_args,
            &[
                (
                    "atlas_diff_impact",
                    obj(vec![("base_ref", s(&as_option)), ("head_ref", s(""))]),
                ),
                (
                    "atlas_diff_impact",
                    obj(vec![("base_ref", s("HEAD~1")), ("head_ref", s(&as_option))]),
                ),
                (
                    "atlas_diff_impact",
                    obj(vec![("base_ref", s(&as_option)), ("head_ref", s("HEAD"))]),
                ),
                (
                    "atlas_diff_impact",
                    obj(vec![
                        ("base_ref", s("no-such-branch")),
                        ("head_ref", s("HEAD")),
                    ]),
                ),
                (
                    "atlas_diff_impact",
                    obj(vec![("base_ref", s("HEAD~1")), ("head_ref", s("HEAD"))]),
                ),
            ],
        );
        assert_eq!(
            fs::read_to_string(&victim).expect("victim still readable"),
            VICTIM_TEXT,
            "a diff-impact call must never write to a file named in a revision ({server_args:?})"
        );
        for (i, expect) in [
            "base_ref must be a branch",
            "head_ref must be a branch",
            "base_ref must be a branch",
            "base_ref 'no-such-branch' names no commit",
        ]
        .iter()
        .enumerate()
        {
            let (text, is_error) = answer_text(&answers[i]);
            assert!(is_error, "call {i} must be an error: {text}");
            assert!(
                text.starts_with("[invalid_params]") && text.contains(expect),
                "call {i} must name the bad argument: {text}"
            );
        }
        let (text, is_error) = answer_text(&answers[4]);
        assert!(!is_error, "a real range still answers: {text}");
        let body = text
            .trim()
            .strip_prefix("<stored-data>")
            .and_then(|s| s.strip_suffix("</stored-data>"))
            .unwrap_or(&text)
            .trim();
        let parsed = JsonValue::parse(body).expect("diff_impact answer is valid JSON");
        let changed: Vec<&str> = parsed
            .get("changed_files")
            .and_then(JsonValue::as_array)
            .expect("changed_files array")
            .iter()
            .filter_map(JsonValue::as_str)
            .collect();
        assert_eq!(changed, vec!["src/a.rs"], "only the changed file is listed");
        let affected: Vec<&str> = parsed
            .get("affected_nodes")
            .and_then(JsonValue::as_array)
            .expect("affected_nodes array")
            .iter()
            .filter_map(JsonValue::as_str)
            .collect();
        assert!(
            affected.contains(&"rust::src/b.rs::beta"),
            "caller beta in src/b.rs must appear in affected_nodes: {affected:?}"
        );
    }

    // The command line takes the same care.
    let out = scratch.atlas(&[
        "diff-impact",
        "--repo",
        &repo,
        &format!("--base={as_option}"),
    ]);
    assert!(
        !out.status.success(),
        "the command refuses an option as a revision"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("base_ref must be a branch"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read_to_string(&victim).expect("victim"), VICTIM_TEXT);
}

// ---------------------------------------------------------------------------
// `--help` only helps, and `atlas build <file>` is refused
// ---------------------------------------------------------------------------

#[test]
fn subcommand_help_prints_usage_without_building_and_build_refuses_file() {
    let scratch = Scratch::new("help-and-file");
    scratch.two_commit_repo();

    // Running `atlas build --help` (or any subcommand `--help`) must exit 0, print usage,
    // and leave the store and repository completely untouched.
    for cmd in [
        "build",
        "refresh",
        "query",
        "path",
        "explain",
        "communities",
        "god-nodes",
        "surprises",
        "questions",
        "cross-impact",
        "diff-impact",
        "global",
        "prs",
        "export",
        "hook",
        "watch",
        "ready",
        "mcp",
    ] {
        let out = scratch.atlas(&[cmd, "--help"]);
        assert_ok(&out, &format!("atlas {cmd} --help"));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("Usage:"),
            "atlas {cmd} --help must print usage, got: {stdout}"
        );
    }
    let store_entries: Vec<_> = fs::read_dir(scratch.store()).unwrap().flatten().collect();
    assert!(
        store_entries.is_empty(),
        "--help must not create store entries: {store_entries:?}"
    );
    assert!(
        !scratch.repo().join(".atlas").exists(),
        "--help must not create .atlas inside repo"
    );

    // `atlas build <file>` must be refused rather than widened to the parent directory.
    let file_arg = path_str(&scratch.repo().join("src/a.rs"));
    let out = scratch.atlas(&["build", &file_arg]);
    assert!(
        !out.status.success(),
        "atlas build <file> must fail, stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("is a file"),
        "expected file refusal error, got: {stderr}"
    );
    assert!(
        fs::read_dir(scratch.store()).unwrap().flatten().count() == 0,
        "refused file build must write nothing"
    );
}

// ---------------------------------------------------------------------------
// Zero-setup `atlas_build` + first-read background build + `ready --json`
// ---------------------------------------------------------------------------

#[test]
fn atlas_build_and_first_read_background_build_match_wire_contract() {
    let scratch = Scratch::new("zero-setup");
    scratch.two_commit_repo();
    let repo = path_str(&scratch.repo());

    // 1. `ready --json` before build reports `missing` + `health: UNINDEXED` with atlas_build fix and fix_shell.
    let ready_missing = scratch.atlas(&["ready", "--repo", &repo, "--json"]);
    assert_ok(&ready_missing, "ready missing");
    let rj = JsonValue::parse(&String::from_utf8_lossy(&ready_missing.stdout)).unwrap();
    assert_eq!(rj.get("state").and_then(JsonValue::as_str), Some("missing"));
    assert_eq!(
        rj.get("health").and_then(JsonValue::as_str),
        Some("UNINDEXED")
    );
    assert_eq!(rj.get("ready").and_then(JsonValue::as_bool), Some(false));
    assert!(rj
        .get("fix")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .contains("atlas_build"));
    assert!(rj
        .get("fix_shell")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .contains("atlas build"));

    // 2. `--readonly` server with no graph starts nothing and says so.
    let ro_answers = scratch.mcp(&["--readonly"], &[("atlas_god_nodes", obj(vec![]))]);
    let (ro_text, ro_err) = answer_text(&ro_answers[0]);
    assert!(ro_err);
    assert!(
        ro_text.starts_with("[not_found]") && ro_text.contains("this server is read-only"),
        "unexpected readonly answer: {ro_text}"
    );

    // 3. `atlas_build {estimate_only: true}` returns plain JSON estimate without building.
    let est_answers = scratch.mcp(
        &[],
        &[(
            "atlas_build",
            obj(vec![("estimate_only", JsonValue::Bool(true))]),
        )],
    );
    let (est_text, est_err) = answer_text(&est_answers[0]);
    assert!(!est_err, "estimate_only failed: {est_text}");
    assert!(
        !est_text.contains("<stored-data>"),
        "atlas_build must return plain unfenced JSON: {est_text}"
    );
    let est_json = JsonValue::parse(&est_text).expect("parse estimate JSON");
    assert_eq!(
        est_json.get("state").and_then(JsonValue::as_str),
        Some("estimate")
    );
    assert!(
        est_json
            .get("estimate")
            .and_then(|e| e.get("files"))
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
            >= 2
    );

    // 4. First read call on read-write server with `wait_ms: 0` starts background build and
    //    returns a NON-ERROR structured indexing payload (`velum::health::indexing_progress_json`),
    //    never an MCP error; `atlas_build` joins and finishes cleanly; subsequent read answers.
    let rw_answers = scratch.mcp(
        &[],
        &[
            ("atlas_god_nodes", obj(vec![("wait_ms", JsonValue::Int(0))])),
            (
                "atlas_build",
                obj(vec![("wait_seconds", JsonValue::Int(30))]),
            ),
            ("atlas_god_nodes", obj(vec![])),
        ],
    );
    let (first_text, first_err) = answer_text(&rw_answers[0]);
    assert!(
        !first_err,
        "cold-start indexing must NEVER return an MCP error: {first_text}"
    );
    // Either finished within 0ms or returned structured `status: "indexing"` progress JSON.
    let first_json_str = first_text
        .trim()
        .strip_prefix("<stored-data>")
        .and_then(|s| s.strip_suffix("</stored-data>"))
        .unwrap_or(&first_text)
        .trim();
    let first_json = JsonValue::parse(first_json_str).expect("first read returns valid JSON");
    let is_indexing = first_json.get("status").and_then(JsonValue::as_str) == Some("indexing")
        && first_json.get("health").and_then(JsonValue::as_str) == Some("INDEXING")
        && first_json
            .get("job_id")
            .and_then(JsonValue::as_str)
            .is_some();
    let is_already_ready = first_json.get("god_nodes").is_some();
    assert!(
        is_indexing || is_already_ready,
        "unexpected cold-start first-read JSON: {first_text}"
    );

    let (build_text, build_err) = answer_text(&rw_answers[1]);
    assert!(!build_err, "atlas_build failed: {build_text}");
    let build_json = JsonValue::parse(&build_text).expect("parse atlas_build JSON");
    assert_eq!(
        build_json.get("state").and_then(JsonValue::as_str),
        Some("done")
    );
    let report = build_json.get("report").expect("done answer has report");
    assert!(report.get("nodes").and_then(JsonValue::as_u64).unwrap_or(0) >= 2);
    assert!(report
        .get("analysed_at")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .ends_with('Z'));
    assert!(report
        .get("analysed_commit")
        .and_then(JsonValue::as_str)
        .map(|s| s.len() >= 40)
        .unwrap_or(false));

    let (second_text, second_err) = answer_text(&rw_answers[2]);
    assert!(!second_err, "read after build must succeed: {second_text}");
    assert!(second_text.contains("god_nodes"));

    // 5. `ready --json` after build reports `ready`, `health: READY`, `behind_commits: 0`, and commit SHA.
    let ready_ok = scratch.atlas(&["ready", "--repo", &repo, "--json"]);
    assert_ok(&ready_ok, "ready after build");
    let rj2 = JsonValue::parse(&String::from_utf8_lossy(&ready_ok.stdout)).unwrap();
    assert_eq!(rj2.get("state").and_then(JsonValue::as_str), Some("ready"));
    assert_eq!(rj2.get("health").and_then(JsonValue::as_str), Some("READY"));
    assert_eq!(
        rj2.get("behind_commits").and_then(JsonValue::as_i64),
        Some(0)
    );
}

// ---------------------------------------------------------------------------
// Per-project store isolation + linked worktrees + git ignore routes + sensitive count
// ---------------------------------------------------------------------------

#[test]
fn absolute_atlas_dir_isolates_projects_and_linked_worktree_builds_own_files() {
    let scratch = Scratch::new("iso-wt");
    scratch.two_commit_repo();
    let main_repo = scratch.repo();

    // Create a second independent project sharing the same absolute ATLAS_DIR.
    let other_repo = scratch.root.join("other");
    fs::create_dir_all(other_repo.join("src")).unwrap();
    fs::write(
        other_repo.join("src/unique_other.rs"),
        "pub fn only_in_other_project() {}\n",
    )
    .unwrap();

    assert_ok(
        &scratch.atlas(&["build", &path_str(&main_repo)]),
        "build main",
    );
    assert_ok(
        &scratch.atlas(&["build", &path_str(&other_repo)]),
        "build other",
    );

    // Asking about `other_repo` via MCP must never return `main_repo` symbols, and vice versa.
    let answers = scratch.mcp(
        &[],
        &[
            (
                "atlas_query_subgraph",
                obj(vec![
                    ("query", s("only_in_other_project")),
                    ("project_dir", s(path_str(&other_repo))),
                ]),
            ),
            (
                "atlas_query_subgraph",
                obj(vec![
                    ("query", s("only_in_other_project")),
                    ("project_dir", s(path_str(&main_repo))),
                    ("fuzzy", JsonValue::Bool(false)),
                ]),
            ),
        ],
    );
    let (other_text, other_err) = answer_text(&answers[0]);
    assert!(!other_err);
    assert!(other_text.contains("only_in_other_project"));
    let (main_text, main_err) = answer_text(&answers[1]);
    assert!(!main_err);
    assert!(
        main_text.contains("\"node_count\":0"),
        "main project store leaked symbols from other project: {main_text}"
    );

    // Linked git worktree: add a commit touching `src/wt_only.rs` exclusively in the worktree.
    let wt_dir = scratch.root.join("wt-feature");
    scratch.git(&["worktree", "add", "-q", "-b", "feat-wt", &path_str(&wt_dir)]);
    fs::write(
        wt_dir.join("src/wt_only.rs"),
        "pub fn worktree_only_fn() {}\n",
    )
    .unwrap();
    let wt_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&wt_dir)
            .args([
                "-c",
                "user.name=Atlas Test",
                "-c",
                "user.email=atlas@example.com",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", scratch.root.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("git in worktree");
        assert!(
            out.status.success(),
            "{:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    wt_git(&["add", "-A"]);
    wt_git(&["commit", "-q", "-m", "worktree commit"]);

    assert_ok(
        &scratch.atlas(&["build", &path_str(&wt_dir)]),
        "build worktree",
    );
    let wt_answers = scratch.mcp(
        &[],
        &[
            (
                "atlas_query_subgraph",
                obj(vec![
                    ("query", s("worktree_only_fn")),
                    ("project_dir", s(path_str(&wt_dir))),
                ]),
            ),
            (
                "atlas_diff_impact",
                obj(vec![
                    ("base_ref", s("HEAD~1")),
                    ("head_ref", s("HEAD")),
                    ("project_dir", s(path_str(&wt_dir))),
                ]),
            ),
        ],
    );
    let (wt_q, wt_q_err) = answer_text(&wt_answers[0]);
    assert!(
        !wt_q_err && wt_q.contains("worktree_only_fn"),
        "got: {wt_q}"
    );
    let (wt_diff, wt_diff_err) = answer_text(&wt_answers[1]);
    assert!(
        !wt_diff_err && wt_diff.contains("src/wt_only.rs") && !wt_diff.contains("src/a.rs"),
        "worktree diff-impact must report worktree's own diff: {wt_diff}"
    );
}

#[test]
fn git_ignore_routes_sensitive_count_and_storage_defaults_hold() {
    let scratch = Scratch::new("ignore-routes");
    scratch.git(&["init", "-q", "-b", "main"]);

    // Global gitignore configured in the scratch gitconfig.
    let global_ignore = scratch.root.join("global_gitignore");
    fs::write(&global_ignore, "ignored_global.rs\n").unwrap();
    let global_ignore_str = path_str(&global_ignore).replace('\\', "/");
    fs::write(
        scratch.root.join("gitconfig"),
        format!("[core]\n\texcludesFile = {global_ignore_str}\n"),
    )
    .unwrap();

    // `.gitignore` and `.git/info/exclude`.
    scratch.write(".gitignore", "ignored_dotgit.rs\n");
    fs::write(
        scratch.repo().join(".git/info/exclude"),
        ".swarmwork/\nignored_exclude.rs\n",
    )
    .unwrap();

    scratch.write("src/kept.rs", "pub fn kept_fn() {}\n");
    scratch.write("src/secret_keys.rs", "pub fn hidden_secret() {}\n");
    scratch.write("ignored_dotgit.rs", "pub fn ig1() {}\n");
    scratch.write("ignored_exclude.rs", "pub fn ig2() {}\n");
    scratch.write("ignored_global.rs", "pub fn ig3() {}\n");
    scratch.write(".swarmwork/note.md", "# Brief\n");

    let repo = path_str(&scratch.repo());
    let build = scratch.atlas(&["build", &repo, "--json"]);
    assert_ok(&build, "build with ignore routes");
    let bj = JsonValue::parse(&String::from_utf8_lossy(&build.stdout)).unwrap();
    assert_eq!(
        bj.get("skipped_sensitive").and_then(JsonValue::as_u64),
        Some(1),
        "build report must count dropped sensitive files: {bj:?}"
    );
    assert_eq!(
        bj.get("file_count").and_then(JsonValue::as_u64),
        Some(1),
        "only src/kept.rs should be indexed (all 3 gitignore routes excluded): {bj:?}"
    );

    let out_dir = PathBuf::from(bj.get("out_dir").and_then(JsonValue::as_str).unwrap());
    assert!(out_dir.join("atlas.bin").exists());
    assert!(
        !out_dir.join("graph.json").exists(),
        "graph.json must not be written by default"
    );
    assert!(
        !out_dir.join("cache").exists(),
        "unused cache/ directory must not be written"
    );

    // Explicit `--json-graph` writes graph.json on demand.
    assert_ok(
        &scratch.atlas(&["build", &repo, "--json-graph", "--force"]),
        "build --json-graph",
    );
    assert!(out_dir.join("graph.json").exists());
}

#[test]
fn behind_head_reports_staleness_or_refreshes_inline_and_honest_flags_hold() {
    let scratch = Scratch::new("behind-and-flags");
    scratch.two_commit_repo();
    let repo = path_str(&scratch.repo());
    assert_ok(&scratch.atlas(&["build", &repo]), "initial build");
    let old_sha = scratch.git(&["rev-parse", "HEAD"]);

    // Advance HEAD by one commit.
    scratch.write("src/c.rs", "pub fn delta() {}\n");
    scratch.commit_all("three");
    let new_sha = scratch.git(&["rev-parse", "HEAD"]);

    // 1. `ready --json` reports stale and behind_commits = 1.
    let ready = scratch.atlas(&["ready", "--repo", &repo, "--json"]);
    assert_ok(&ready, "ready stale");
    let rj = JsonValue::parse(&String::from_utf8_lossy(&ready.stdout)).unwrap();
    assert_eq!(rj.get("state").and_then(JsonValue::as_str), Some("stale"));
    assert_eq!(
        rj.get("behind_commits").and_then(JsonValue::as_i64),
        Some(1)
    );
    assert_eq!(
        rj.get("analysed_commit").and_then(JsonValue::as_str),
        Some(old_sha.as_str())
    );

    // 2. Read-only server cannot rebuild, so it answers from old graph WITH behind_commits,
    //    and `atlas_query_subgraph` still respects tight `max_chars` with behind metadata appended.
    let ro = scratch.mcp(
        &["--readonly"],
        &[
            ("atlas_graph_stats", obj(vec![])),
            (
                "atlas_query_subgraph",
                obj(vec![
                    ("query", s("alpha")),
                    ("max_chars", JsonValue::Int(500)),
                ]),
            ),
        ],
    );
    let (ro_text, ro_err) = answer_text(&ro[0]);
    assert!(!ro_err, "readonly stats failed: {ro_text}");
    assert!(
        ro_text.contains("\"behind_commits\":1") && ro_text.contains(&old_sha),
        "readonly answer behind HEAD must include behind_commits and analysed_commit: {ro_text}"
    );
    assert!(
        !ro_text.contains(r"\\?\") && !ro_text.contains(r"\\\\?\\"),
        "atlas_graph_stats must not expose Windows verbatim prefix: {ro_text}"
    );
    let (ro_sub, ro_sub_err) = answer_text(&ro[1]);
    assert!(!ro_sub_err, "readonly query_subgraph failed: {ro_sub}");
    let sub_json_str = ro_sub
        .lines()
        .find(|l| l.trim_start().starts_with('{'))
        .expect("fenced query_subgraph payload contains compact JSON line");
    assert!(
        sub_json_str.len() <= 500,
        "behind-HEAD query_subgraph must stay within max_chars=500, got {} bytes: {sub_json_str}",
        sub_json_str.len()
    );
    let sub_json = JsonValue::parse(sub_json_str).expect("valid compact subgraph JSON");
    assert_eq!(
        sub_json.get("behind_commits").and_then(JsonValue::as_i64),
        Some(1),
        "behind-HEAD query_subgraph must include behind_commits=1: {sub_json_str}"
    );

    // 3. Read-write server refreshes inline because this small repo builds in <5s.
    let rw = scratch.mcp(
        &[],
        &[
            ("atlas_graph_stats", obj(vec![])),
            (
                "atlas_cross_impact",
                obj(vec![("target", s("no_such_symbol_zzz"))]),
            ),
        ],
    );
    let (rw_stats, rw_err) = answer_text(&rw[0]);
    assert!(!rw_err, "rw stats failed: {rw_stats}");
    assert!(
        rw_stats.contains(&new_sha) && !rw_stats.contains("\"behind_commits\""),
        "cheap inline refresh should update graph to HEAD and omit behind_commits: {rw_stats}"
    );

    // 4. Unknown target in `atlas_cross_impact` is an error, not affected_count: 0.
    let (ci_text, ci_err) = answer_text(&rw[1]);
    assert!(ci_err, "unknown target must error: {ci_text}");
    assert!(
        ci_text.contains("unknown target"),
        "expected unknown target message: {ci_text}"
    );

    // 5. CLI `--low-priority` is refused honestly; unknown target exits non-zero.
    let lp = scratch.atlas(&["refresh", &repo, "--low-priority"]);
    assert!(!lp.status.success(), "--low-priority must be refused");
    assert!(String::from_utf8_lossy(&lp.stderr).contains("--low-priority was removed"));

    let ci_cli = scratch.atlas(&["cross-impact", "no_such_symbol_zzz", "--repo", &repo]);
    assert!(
        !ci_cli.status.success(),
        "unknown target CLI must exit non-zero"
    );
}

// ---------------------------------------------------------------------------
// Unknown CLI flags are rejected (never trigger a build) + dead-PID lock recovery
// ---------------------------------------------------------------------------

#[test]
fn unknown_cli_flags_are_refused_without_building_and_dead_pid_lock_is_reclaimed() {
    let scratch = Scratch::new("flags-and-lock");
    scratch.two_commit_repo();
    let repo = path_str(&scratch.repo());

    let victim = scratch.root.join("victim.txt");
    fs::write(&victim, VICTIM_TEXT).expect("write victim");
    let output_flag = format!("--output={}", path_str(&victim));

    // Unknown flags on build/refresh/watch/ready must exit non-zero and write nothing.
    for args in [
        vec!["build", output_flag.as_str()],
        vec!["build", "--upload-pack=whoami"],
        vec!["build", "-c"],
        vec!["build", "--version"],
        vec!["build", repo.as_str(), "--low-priority"],
        vec!["refresh", repo.as_str(), "--unknown-flag"],
        vec!["watch", repo.as_str(), "--unknown-flag"],
        vec!["ready", "--repo", repo.as_str(), "--unknown-flag"],
        vec!["version", "--bad"],
    ] {
        let out = scratch.atlas(&args);
        assert!(
            !out.status.success(),
            "atlas {args:?} must fail on unknown flag, stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("unknown flag"),
            "atlas {args:?} must report unknown flag, stderr={stderr}"
        );
    }
    assert_eq!(fs::read_to_string(&victim).expect("victim"), VICTIM_TEXT);
    assert_eq!(
        fs::read_dir(scratch.store()).unwrap().flatten().count(),
        0,
        "unknown flags must not create any store artifacts"
    );

    // Dead-PID build.lock / build-state.json must be reclaimed immediately (not wedged 600s).
    let ready_missing = scratch.atlas(&["ready", "--repo", &repo, "--json"]);
    assert_ok(&ready_missing, "ready missing");
    let rj = JsonValue::parse(&String::from_utf8_lossy(&ready_missing.stdout)).unwrap();
    let repo_root_str = rj.get("repo_root").and_then(JsonValue::as_str).unwrap();
    assert!(
        !repo_root_str.starts_with(r"\\?\"),
        "user-facing repo_root must not expose Windows verbatim prefix: {repo_root_str}"
    );
    let store_dir = PathBuf::from(rj.get("atlas_dir").and_then(JsonValue::as_str).unwrap());
    fs::create_dir_all(&store_dir).unwrap();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    fs::write(
        store_dir.join("build-state.json"),
        format!(
            r#"{{"state":"running","pid":999999,"started_ms":{now_ms},"finished_ms":null,"duration_ms":null,"estimate":{{"files":2,"seconds":1,"memory_mb":33,"disk_mb":2}},"report":null,"error":null}}"#
        ),
    )
    .unwrap();

    // Empty, corrupt, pid=0, and dead-PID build.lock files must all report state=missing (not wedged).
    for (case, content) in [
        ("empty", String::new()),
        ("corrupt", "not-a-pid-file\n".to_string()),
        ("pid_zero", format!("pid=0\nts_ms={now_ms}\n")),
        ("dead_pid", format!("pid=999999\nts_ms={now_ms}\n")),
    ] {
        fs::write(store_dir.join("build.lock"), &content).unwrap();
        let ready_out = scratch.atlas(&["ready", "--repo", &repo, "--json"]);
        assert_ok(&ready_out, &format!("ready after {case} lock"));
        let rj_case = JsonValue::parse(&String::from_utf8_lossy(&ready_out.stdout)).unwrap();
        assert_eq!(
            rj_case.get("state").and_then(JsonValue::as_str),
            Some("missing"),
            "{case} build.lock must not wedge ready --json in building state: {rj_case:?}"
        );
    }

    // A live owner PID in build.lock must still be treated as active (state = building).
    let live_pid = std::process::id();
    fs::write(
        store_dir.join("build.lock"),
        format!("pid={live_pid}\nts_ms={now_ms}\n"),
    )
    .unwrap();
    let ready_live = scratch.atlas(&["ready", "--repo", &repo, "--json"]);
    assert_ok(&ready_live, "ready with live lock");
    let rj_live = JsonValue::parse(&String::from_utf8_lossy(&ready_live.stdout)).unwrap();
    assert_eq!(
        rj_live.get("state").and_then(JsonValue::as_str),
        Some("building"),
        "live-PID build.lock must report building: {rj_live:?}"
    );

    // Restore dead-PID lock; `atlas_build` must immediately reclaim it and complete cleanly.
    fs::write(
        store_dir.join("build.lock"),
        format!("pid=999999\nts_ms={now_ms}\n"),
    )
    .unwrap();
    let answers = scratch.mcp(
        &[],
        &[(
            "atlas_build",
            obj(vec![("wait_seconds", JsonValue::Int(20))]),
        )],
    );
    let (build_text, build_err) = answer_text(&answers[0]);
    assert!(
        !build_err,
        "atlas_build failed after dead lock: {build_text}"
    );
    let bj = JsonValue::parse(&build_text).unwrap();
    assert_eq!(bj.get("state").and_then(JsonValue::as_str), Some("done"));
    let project_str = bj.get("project").and_then(JsonValue::as_str).unwrap();
    assert!(
        !project_str.starts_with(r"\\?\"),
        "atlas_build.project must not expose Windows verbatim prefix: {project_str}"
    );

    // Dead-PID refresh.lock must also be reclaimed immediately by `atlas refresh`.
    fs::write(
        store_dir.join("refresh.lock"),
        format!("pid=999999\nts_ms={now_ms}\n"),
    )
    .unwrap();
    let refresh_out = scratch.atlas(&["refresh", &repo, "--json"]);
    assert_ok(&refresh_out, "refresh reclaiming dead lock");
    let refresh_stdout = String::from_utf8_lossy(&refresh_out.stdout);
    let rref = JsonValue::parse(&refresh_stdout).unwrap();
    assert_eq!(
        rref.get("skipped").and_then(JsonValue::as_bool),
        Some(false),
        "dead-PID refresh.lock must be reclaimed, not skipped: {refresh_stdout}"
    );
    assert!(
        !refresh_stdout.contains(r"\\?\") && !refresh_stdout.contains(r"\\\\?\\"),
        "refresh --json must not expose Windows verbatim prefix: {refresh_stdout}"
    );

    // Rebuilding creates a backup_path, and `atlas export --json` emits out_dir/files; neither may leak `\\?\`.
    let rebuild_out = scratch.atlas(&["build", &repo, "--json"]);
    assert_ok(&rebuild_out, "second build with backup");
    let rebuild_stdout = String::from_utf8_lossy(&rebuild_out.stdout);
    assert!(
        !rebuild_stdout.contains(r"\\?\") && !rebuild_stdout.contains(r"\\\\?\\"),
        "build --json (with backup_path) must not expose Windows verbatim prefix: {rebuild_stdout}"
    );
    let export_out = scratch.atlas(&["export", "--format", "svg", "--repo", &repo, "--json"]);
    assert_ok(&export_out, "export svg --json");
    let export_stdout = String::from_utf8_lossy(&export_out.stdout);
    assert!(
        !export_stdout.contains(r"\\?\") && !export_stdout.contains(r"\\\\?\\"),
        "export --json must not expose Windows verbatim prefix: {export_stdout}"
    );
}

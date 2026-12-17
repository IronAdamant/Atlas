//! Tests that run the two real programs (`atlas`, `atlas-mcp`) against a scratch git repository,
//! the way an agent or a person meets them. Every test keeps its files and its graph store under
//! one temporary folder and removes it at the end.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use atlas::velum::crypto::random_hex;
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
        let root = std::env::temp_dir().join(format!("atlas-e2e-{tag}-{}", random_hex(6)));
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

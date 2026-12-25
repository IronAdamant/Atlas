//! Pass #1 Adversarial QA regression suite for Atlas (defects A1-A5).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use atlas::velum::crypto::id_hex;
use atlas::velum::health::{HealthState, ReadyEnvelope};
use atlas::velum::json::JsonValue;

const ATLAS: &str = env!("CARGO_BIN_EXE_atlas");
const ATLAS_MCP: &str = env!("CARGO_BIN_EXE_atlas-mcp");

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("atlas-qa1-{tag}-{}", id_hex(6)));
        fs::create_dir_all(root.join("repo")).unwrap();
        fs::write(root.join("gitconfig"), "").unwrap();
        Self { root }
    }

    fn repo(&self) -> PathBuf {
        self.root.join("repo")
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.repo().join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, content).unwrap();
    }

    fn git_in(&self, dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=Atlas QA",
                "-c",
                "user.email=qa@example.com",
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
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn atlas(&self, args: &[&str]) -> std::process::Output {
        Command::new(ATLAS)
            .args(args)
            .env_remove("ATLAS_DIR")
            .env("GIT_CONFIG_GLOBAL", self.root.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&self.root)
            .stdin(Stdio::null())
            .output()
            .expect("run atlas")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a1_ready_json_emits_error_ready_envelope_on_refused_roots() {
    let fx = Fixture::new("a1-ready");
    let ads_target = format!("{}:stream", fx.repo().display());
    let mut bad_roots: Vec<String> = vec![
        r"C:\Users\miko5".into(),
        r"C:\".into(),
        r"D:\".into(),
        "/".into(),
        r"\\?\CON".into(),
        "CON".into(),
        "NUL".into(),
        ads_target,
    ];
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        bad_roots.push(PathBuf::from(home).to_string_lossy().into_owned());
    }

    for bad in &bad_roots {
        let out = fx.atlas(&["ready", "--json", "--project-root", bad]);
        assert!(
            !out.status.success(),
            "ready --json on refused root {bad} must exit non-zero"
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.trim().is_empty(),
            "ready --json on refused root {bad} must emit ReadyEnvelope on stdout, stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed = JsonValue::parse(stdout.trim())
            .unwrap_or_else(|e| panic!("invalid JSON for {bad}: {e} ({stdout})"));
        let env = ReadyEnvelope::from_json(&parsed)
            .unwrap_or_else(|e| panic!("invalid ReadyEnvelope for {bad}: {e} ({stdout})"));
        assert_eq!(env.health, HealthState::Error, "bad root: {bad}");
        assert!(!env.ready, "bad root: {bad}");
        assert!(env.is_consistent(), "bad root: {bad}");
    }
}

#[test]
fn a2_warm_and_build_exclude_local_atlas_dir_keeping_git_status_clean() {
    let fx = Fixture::new("a2-git-exclude");
    let repo = fx.repo();
    fx.git_in(&repo, &["init", "-q", "-b", "main"]);
    fx.write("src/lib.rs", "pub fn clean_repo_anchor() -> i32 { 42 }\n");
    fx.git_in(&repo, &["add", "-A"]);
    fx.git_in(&repo, &["commit", "-q", "-m", "init"]);

    let repo_str = repo.to_string_lossy().into_owned();
    let warm = fx.atlas(&["--warm", "--project-root", &repo_str, "--json"]);
    assert!(
        warm.status.success(),
        "atlas --warm failed: {}",
        String::from_utf8_lossy(&warm.stderr)
    );
    assert!(repo.join(".atlas").is_dir());

    let status_after_warm = fx.git_in(&repo, &["status", "--porcelain"]);
    assert!(
        status_after_warm.trim().is_empty(),
        "git status must stay clean after --warm, got: {status_after_warm:?}"
    );

    // Second build must keep exclude idempotent without duplicate entries.
    let build = fx.atlas(&["build", "--project-root", &repo_str, "--json"]);
    assert!(
        build.status.success(),
        "atlas build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let exclude = fs::read_to_string(repo.join(".git/info/exclude")).unwrap();
    let matches = exclude.lines().filter(|l| l.trim() == ".atlas/").count();
    assert_eq!(
        matches, 1,
        "expected exactly one .atlas/ exclude entry: {exclude}"
    );
    assert!(fx
        .git_in(&repo, &["status", "--porcelain"])
        .trim()
        .is_empty());

    // Linked git worktree also inherits clean git status via commondir/info/exclude.
    let wt = fx.root.join("wt-branch");
    let wt_str = wt.to_string_lossy().into_owned();
    fx.git_in(&repo, &["worktree", "add", "-q", "-b", "feat-wt", &wt_str]);
    let wt_warm = fx.atlas(&["--warm", "--project-root", &wt_str, "--json"]);
    assert!(
        wt_warm.status.success(),
        "worktree warm failed: {}",
        String::from_utf8_lossy(&wt_warm.stderr)
    );
    let wt_status = fx.git_in(&wt, &["status", "--porcelain"]);
    assert!(
        wt_status.trim().is_empty(),
        "worktree git status must stay clean after --warm, got: {wt_status:?}"
    );
}

#[test]
fn a3_and_a4_commented_cfg_not_poisoned_and_extern_abi_fns_extracted() {
    let fx = Fixture::new("a3-a4-rust");
    let repo = fx.repo();
    fx.git_in(&repo, &["init", "-q", "-b", "main"]);
    fx.write(
        "src/lib.rs",
        r##"
#[allow(dead_code)] // #[cfg(test)] #[cfg(windows)]
pub fn prod_with_commented_cfg() -> u32 { 1 }

#[allow(dead_code)] /* #[cfg(test)] #[cfg(target_os = "windows")] */
pub fn prod_with_block_commented_cfg() -> u32 { 2 }

#[allow(dead_code)] pub fn prod_inline_str_cfg() -> &'static str { "#[cfg(test)]" }

#[cfg(test)]
fn actual_unit_test_fn() {}

pub extern "C" fn extern_ffi_fn() -> i32 { 0 }
pub unsafe extern "system" fn extern_system_fn() -> i32 { 1 }
pub const unsafe extern "C-unwind" fn extern_const_unwind_fn() -> i32 { 2 }
pub extern fn extern_default_abi_fn() -> i32 { 3 }
extern "C" fn private_extern_c_fn() -> i32 { 4 }
"##,
    );
    fx.git_in(&repo, &["add", "-A"]);
    fx.git_in(&repo, &["commit", "-q", "-m", "rust fixtures"]);
    let repo_str = repo.to_string_lossy().into_owned();

    let build = fx.atlas(&["build", "--project-root", &repo_str, "--json"]);
    assert!(
        build.status.success(),
        "build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    // A3: production functions with commented-out #[cfg(test)] / #[cfg(windows)] must NOT be dropped.
    for prod in [
        "prod_with_commented_cfg",
        "prod_with_block_commented_cfg",
        "prod_inline_str_cfg",
    ] {
        let out = fx.atlas(&[
            "explain",
            prod,
            "--project-root",
            &repo_str,
            "--exclude-tests",
            "--target-os",
            "linux",
            "--json",
        ]);
        assert!(out.status.success());
        let j = JsonValue::parse(&String::from_utf8_lossy(&out.stdout)).unwrap();
        assert_eq!(
            j.get("found").and_then(JsonValue::as_bool),
            Some(true),
            "production function {prod} was falsely filtered out: {j}"
        );
    }

    // Real #[cfg(test)] function must still be filtered by --exclude-tests.
    let test_out = fx.atlas(&[
        "explain",
        "actual_unit_test_fn",
        "--project-root",
        &repo_str,
        "--exclude-tests",
        "--json",
    ]);
    assert!(test_out.status.success());
    let tj = JsonValue::parse(&String::from_utf8_lossy(&test_out.stdout)).unwrap();
    assert_eq!(
        tj.get("found").and_then(JsonValue::as_bool),
        Some(false),
        "actual #[cfg(test)] fn must be excluded by --exclude-tests: {tj}"
    );

    // A4: extern "C" fn / extern fn declarations must all be extracted.
    for ffi_fn in [
        "extern_ffi_fn",
        "extern_system_fn",
        "extern_const_unwind_fn",
        "extern_default_abi_fn",
        "private_extern_c_fn",
    ] {
        let out = fx.atlas(&["explain", ffi_fn, "--project-root", &repo_str, "--json"]);
        assert!(out.status.success());
        let j = JsonValue::parse(&String::from_utf8_lossy(&out.stdout)).unwrap();
        assert_eq!(
            j.get("found").and_then(JsonValue::as_bool),
            Some(true),
            "extern fn {ffi_fn} was dropped by extractor: {j}"
        );
    }
}

#[test]
fn a5_mcp_global_query_rejects_windows_device_paths_without_deadlock() {
    let fx = Fixture::new("a5-mcp-device");
    let start = Instant::now();
    let mut child = Command::new(ATLAS_MCP)
        .env_remove("ATLAS_DIR")
        .current_dir(&fx.root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn atlas-mcp");

    {
        let stdin = child.stdin.as_mut().unwrap();
        let bad_paths = [r"\\?\CON", r"\\.\CON", "CON", "NUL", r"C:\tmp\COM1.bin"];
        for (idx, dev_path) in bad_paths.iter().enumerate() {
            let req = JsonValue::object(vec![
                ("jsonrpc", JsonValue::Str("2.0".into())),
                ("id", JsonValue::Int((idx + 1) as i64)),
                ("method", JsonValue::Str("tools/call".into())),
                (
                    "params",
                    JsonValue::object(vec![
                        ("name", JsonValue::Str("atlas_global_query".into())),
                        (
                            "arguments",
                            JsonValue::object(vec![
                                ("query", JsonValue::Str("x".into())),
                                ("global_graph_path", JsonValue::Str((*dev_path).into())),
                            ]),
                        ),
                    ]),
                ),
            ]);
            writeln!(stdin, "{}", req.to_json_string()).unwrap();
        }
        // Follow up with ping to prove the single-threaded stdio loop stayed alive and responsive.
        let ping = JsonValue::object(vec![
            ("jsonrpc", JsonValue::Str("2.0".into())),
            ("id", JsonValue::Int(99)),
            ("method", JsonValue::Str("ping".into())),
        ]);
        writeln!(stdin, "{}", ping.to_json_string()).unwrap();
    }

    let out = child.wait_with_output().expect("wait atlas-mcp");
    assert!(
        start.elapsed().as_secs() < 10,
        "atlas-mcp took too long (possible device deadlock)"
    );
    assert!(
        out.status.success(),
        "atlas-mcp exited non-zero: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<JsonValue> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| JsonValue::parse(l).expect("parse MCP response"))
        .collect();
    assert_eq!(lines.len(), 6, "expected 5 error responses + 1 ping");

    for resp in &lines[..5] {
        let is_err = resp
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(JsonValue::as_bool);
        assert_eq!(
            is_err,
            Some(true),
            "device path must return isError: true: {resp}"
        );
    }
    assert_eq!(lines[5].get("id").and_then(JsonValue::as_u64), Some(99));
    assert!(
        lines[5].get("result").is_some() && lines[5].get("error").is_none(),
        "subsequent ping after device-path rejection must succeed: {}",
        lines[5]
    );
}

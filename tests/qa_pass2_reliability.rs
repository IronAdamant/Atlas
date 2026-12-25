//! Pass #2 Adversarial QA regression tests — Reliability, Concurrency, BOM, Staleness, Watch & SCIP:
//! `AT-P2-6`, `AT-P2-7`, `AT-P2-8`, `AT-P2-10`, `AT-P2-11`, `AT-P2-12`.

mod qa_pass2_support;

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use atlas::velum::json::JsonValue;
use qa_pass2_support::{create_dir_link, extract_tool_text, tool_call_req, Scratch, ATLAS};

#[test]
fn at_p2_6_corrupt_store_fails_closed_across_ready_warm_and_mcp() {
    let fx = Scratch::new("corrupt-store");
    fx.write("src/lib.rs", "pub fn healthy_anchor() -> i32 { 1 }\n");
    let repo = fx.repo();
    let repo_str = repo.to_string_lossy().into_owned();

    assert!(fx
        .atlas(&["build", "--project-root", &repo_str, "--json"])
        .status
        .success());
    let bin = repo.join(".atlas/atlas.bin");
    let garbage = b"CORRUPT_GARBAGE_BYTES";
    fs::write(&bin, garbage).unwrap();

    let rj = fx.atlas(&["ready", "--project-root", &repo_str, "--json"]);
    assert!(!rj.status.success());
    let env = JsonValue::parse(String::from_utf8_lossy(&rj.stdout).trim()).unwrap();
    assert_eq!(env.get("health").and_then(JsonValue::as_str), Some("ERROR"));
    assert_eq!(env.get("ready").and_then(JsonValue::as_bool), Some(false));
    assert!(!fx
        .atlas(&["ready", "--project-root", &repo_str])
        .status
        .success());

    let w = fx.atlas(&["warm", "--project-root", &repo_str, "--json"]);
    assert!(!w.status.success());
    let wj = JsonValue::parse(String::from_utf8_lossy(&w.stdout).trim()).unwrap();
    assert_eq!(wj.get("health").and_then(JsonValue::as_str), Some("ERROR"));
    assert_eq!(fs::read(&bin).unwrap(), garbage);

    let resps = fx.mcp_requests(
        &repo,
        &[tool_call_req(
            1,
            "atlas_query_subgraph",
            JsonValue::object(vec![
                ("project_root", JsonValue::Str(repo_str.clone())),
                ("query", JsonValue::Str("healthy_anchor".into())),
            ]),
        )],
    );
    let (txt, is_err) = extract_tool_text(&resps[0]);
    assert!(is_err, "MCP read on corrupt store must fail closed: {txt}");
    assert_eq!(fs::read(&bin).unwrap(), garbage);

    assert!(fx
        .atlas(&["warm", "--force", "--project-root", &repo_str, "--json"])
        .status
        .success());
}

#[test]
fn at_p2_7_concurrent_cold_builds_and_warms_serialize_cleanly() {
    for mode in ["build", "warm"] {
        let fx = Scratch::new(&format!("concurrent-{mode}"));
        fx.write("src/a.rs", "pub fn alpha_fn() { beta_fn(); }\n");
        fx.write("src/b.rs", "pub fn beta_fn() -> i32 { 9 }\n");
        let repo_str = fx.repo().to_string_lossy().into_owned();
        let root_dir = fx.root.clone();
        let gitcfg = fx.root.join("gitconfig");

        let mut handles = Vec::new();
        for _ in 0..4 {
            let r = repo_str.clone();
            let cwd = root_dir.clone();
            let gc = gitcfg.clone();
            handles.push(thread::spawn(move || {
                Command::new(ATLAS)
                    .args([mode, "--project-root", &r, "--json"])
                    .env_remove("ATLAS_DIR")
                    .env("GIT_CONFIG_GLOBAL", gc)
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .current_dir(cwd)
                    .stdin(Stdio::null())
                    .output()
                    .expect("spawn concurrent atlas")
            }));
        }
        for (idx, h) in handles.into_iter().enumerate() {
            let out = h.join().expect("join thread");
            assert!(
                out.status.success(),
                "concurrent {mode} #{idx} failed: stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[test]
fn at_p2_8_utf8_bom_extracts_line1_symbols_across_five_languages() {
    let fx = Scratch::new("utf8-bom");
    let bom: &[u8] = b"\xEF\xBB\xBF";
    fx.write_bytes(
        "src/bom.rs",
        &[
            bom,
            &b"pub fn alpha_bom_only() {}\npub fn beta_bom_line2() {}\n"[..],
        ]
        .concat(),
    );
    fx.write_bytes(
        "src/bom.py",
        &[
            bom,
            &b"def py_alpha_bom():\n    return 1\ndef py_beta_line2():\n    return 2\n"[..],
        ]
        .concat(),
    );
    fx.write_bytes(
        "sql/bom.sql",
        &[
            bom,
            &b"CREATE TABLE sql_alpha_bom (id INT);\nCREATE TABLE sql_beta_line2 (id INT);\n"[..],
        ]
        .concat(),
    );
    fx.write_bytes(
        "docs/bom.md",
        &[bom, &b"# MdAlphaBom\n\n## MdBetaLine2\nBody text.\n"[..]].concat(),
    );
    fx.write_bytes(
        "infra/bom.tf",
        &[
            bom,
            &b"resource \"aws_s3_bucket\" \"tf_alpha_bom\" {}\nresource \"aws_s3_bucket\" \"tf_beta_line2\" {}\n"[..],
        ]
        .concat(),
    );

    let repo_str = fx.repo().to_string_lossy().into_owned();
    assert!(fx
        .atlas(&["build", "--project-root", &repo_str, "--json"])
        .status
        .success());

    for sym in [
        "alpha_bom_only",
        "py_alpha_bom",
        "sql_alpha_bom",
        "MdAlphaBom",
        "tf_alpha_bom",
    ] {
        let out = fx.atlas(&["explain", sym, "--project-root", &repo_str, "--json"]);
        assert!(out.status.success());
        let j = JsonValue::parse(&String::from_utf8_lossy(&out.stdout)).unwrap();
        assert_eq!(
            j.get("found").and_then(JsonValue::as_bool),
            Some(true),
            "BOM line-1 symbol '{sym}' was dropped: {j}"
        );
    }
}

fn replace_dir_link(link: &Path, target: &Path) {
    #[cfg(windows)]
    {
        if link.exists() || fs::symlink_metadata(link).is_ok() {
            let _ = Command::new("cmd")
                .args(["/C", "rmdir", &link.to_string_lossy()])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(unix)]
    {
        let _ = fs::remove_file(link);
    }
    assert!(create_dir_link(link, target), "create dir link failed");
}

#[test]
fn at_p2_10_warm_detects_git_mv_nongit_delete_and_junction_swap() {
    let fx_git = Scratch::new("warm-git-mv");
    fx_git.git(&["init", "-q", "-b", "main"]);
    fx_git.write(
        "src/validator.py",
        "def validate_token():\n    return True\n",
    );
    fx_git.git(&["add", "-A"]);
    fx_git.git(&["commit", "-q", "-m", "init"]);
    let r_git = fx_git.repo().to_string_lossy().into_owned();
    assert!(fx_git
        .atlas(&["warm", "--project-root", &r_git, "--json"])
        .status
        .success());
    fx_git.git(&["mv", "src/validator.py", "src/validator_renamed.py"]);
    let w_mv = fx_git.atlas(&["warm", "--project-root", &r_git, "--json"]);
    assert!(
        w_mv.status.success(),
        "git mv warm failed: stdout={} stderr={}",
        String::from_utf8_lossy(&w_mv.stdout),
        String::from_utf8_lossy(&w_mv.stderr)
    );
    let wj = JsonValue::parse(String::from_utf8_lossy(&w_mv.stdout).trim()).unwrap();
    assert_eq!(wj.get("skipped").and_then(JsonValue::as_bool), Some(false));

    let fx_ng = Scratch::new("warm-nongit-del");
    fx_ng.write("src/keep1.rs", "pub fn keep_sym_1() {}\n");
    fx_ng.write("src/keep2.rs", "pub fn keep_sym_2() {}\n");
    fx_ng.write("src/keep3.rs", "pub fn keep_sym_3() {}\n");
    fx_ng.write("src/del.rs", "pub fn deleted_sym() {}\n");
    let r_ng = fx_ng.repo().to_string_lossy().into_owned();
    assert!(fx_ng
        .atlas(&["warm", "--project-root", &r_ng, "--json"])
        .status
        .success());
    fs::remove_file(fx_ng.repo().join("src/del.rs")).unwrap();
    let w_del = fx_ng.atlas(&["warm", "--project-root", &r_ng, "--json"]);
    assert!(
        w_del.status.success(),
        "non-git delete warm failed: stdout={} stderr={}",
        String::from_utf8_lossy(&w_del.stdout),
        String::from_utf8_lossy(&w_del.stderr)
    );
    let dj = JsonValue::parse(String::from_utf8_lossy(&w_del.stdout).trim()).unwrap();
    assert_eq!(
        dj.get("skipped").and_then(JsonValue::as_bool),
        Some(false),
        "non-git delete must rebuild: {dj}"
    );

    let fx_j = Scratch::new("warm-junction-swap");
    fx_j.write("dir_a/slot.rs", "pub fn junction_sym_a() {}\n");
    fx_j.write("dir_b/slot.rs", "pub fn junction_sym_b() {}\n");
    let link = fx_j.repo().join("active_dir");
    replace_dir_link(&link, &fx_j.repo().join("dir_a"));
    let r_j = fx_j.repo().to_string_lossy().into_owned();
    assert!(fx_j
        .atlas(&["warm", "--project-root", &r_j, "--json"])
        .status
        .success());
    thread::sleep(Duration::from_millis(30));
    replace_dir_link(&link, &fx_j.repo().join("dir_b"));
    let w_j = fx_j.atlas(&["warm", "--project-root", &r_j, "--json"]);
    assert!(
        w_j.status.success(),
        "junction swap warm failed: stdout={} stderr={}",
        String::from_utf8_lossy(&w_j.stdout),
        String::from_utf8_lossy(&w_j.stderr)
    );
    let jj = JsonValue::parse(String::from_utf8_lossy(&w_j.stdout).trim()).unwrap();
    assert_eq!(
        jj.get("skipped").and_then(JsonValue::as_bool),
        Some(false),
        "junction swap must rebuild: {jj}"
    );
}

#[test]
fn at_p2_11_watch_clamps_poll_ms_and_reaps_dead_pid_lock() {
    let fx = Scratch::new("watch-clamp-lock");
    fx.write("src/lib.rs", "pub fn watch_anchor() {}\n");
    let repo = fx.repo();
    let repo_str = repo.to_string_lossy().into_owned();

    let atlas_dir = repo.join(".atlas");
    fs::create_dir_all(&atlas_dir).unwrap();
    fs::write(
        atlas_dir.join("watch.lock"),
        "pid=999999\ntoken=dead\nstarted_ms=1\n",
    )
    .unwrap();

    let start = Instant::now();
    let out = fx.atlas(&[
        "watch",
        "--project-root",
        &repo_str,
        "--poll-ms",
        "18446744073709551615",
        "--debounce-ms",
        "18446744073709551615",
        "--max-cycles",
        "1",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "watch failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(start.elapsed() < Duration::from_secs(10));
}

#[test]
fn at_p2_12_gitignored_or_malformed_scip_never_aborts_build() {
    let fx = Scratch::new("scip-malformed");
    fx.git(&["init", "-q", "-b", "main"]);
    fx.write("src/lib.rs", "pub fn scip_neighbor() {}\n");
    fx.write(".gitignore", "scip.json\n");
    fx.write("scip.json", "{corrupt scip json");
    let repo_str = fx.repo().to_string_lossy().into_owned();

    assert!(fx
        .atlas(&["build", "--project-root", &repo_str, "--json"])
        .status
        .success());
    fs::remove_file(fx.repo().join(".gitignore")).unwrap();
    assert!(fx
        .atlas(&["build", "--force", "--project-root", &repo_str, "--json"])
        .status
        .success());
}

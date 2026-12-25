//! Meta-Adversarial Review #1 regression tests for Atlas (MR1-12, MR1-28).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use atlas::build_jobs::{
    estimate_build, is_build_lock_active, BuildCoordinator, ReadBuildWaitOutcome,
};
use atlas::velum::crypto::id_hex;
use atlas::velum::json::JsonValue;
use atlas::warm::{run_warm_cli, WarmOptions};

const ATLAS: &str = env!("CARGO_BIN_EXE_atlas");

struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("atlas-mr1-{tag}-{}", id_hex(6)));
        fs::create_dir_all(root.join("repo")).unwrap();
        fs::write(root.join("gitconfig"), "").unwrap();
        Self { root }
    }

    fn repo(&self) -> PathBuf {
        self.root.join("repo")
    }

    fn init_repo(&self) -> PathBuf {
        let repo = self.repo();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args([
                    "-c",
                    "user.name=Atlas MR1",
                    "-c",
                    "user.email=mr1@example.com",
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
        };
        git(&["init", "-q", "-b", "main"]);
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), "pub fn anchor() -> i32 { 42 }\n").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "init"]);
        repo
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

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn wait_for_store_idle(store: &Path) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if store.join("atlas.bin").is_file() && !is_build_lock_active(store) {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn mr1_12_warm_wait_ms_u64_max_never_panics_in_cli_or_library() {
    let fx = Scratch::new("mr1-12-cli");
    let repo = fx.init_repo();
    let repo_str = repo.to_string_lossy().into_owned();

    // Exact MR1-12 repro: `atlas warm --wait-ms 18446744073709551615` must not panic.
    let out = fx.atlas(&[
        "warm",
        "--project-root",
        &repo_str,
        "--wait-ms",
        "18446744073709551615",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "atlas warm --wait-ms u64::MAX failed (exit {:?}): stdout={} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = JsonValue::parse(String::from_utf8_lossy(&out.stdout).trim())
        .expect("valid JSON from atlas warm");
    assert_eq!(
        parsed.get("health").and_then(JsonValue::as_str),
        Some("READY"),
        "expected READY warm payload: {parsed}"
    );

    // Direct library calls with u64::MAX must also clamp and use checked_add without panicking.
    let fx_lib = Scratch::new("mr1-12-lib");
    let lib_repo = fx_lib.init_repo();
    let store1 = fx_lib.root.join("store1");
    let opts = WarmOptions {
        wait_ms: u64::MAX,
        ..WarmOptions::default()
    };
    let res = run_warm_cli(&lib_repo, &store1, &opts).expect("run_warm_cli with u64::MAX");
    assert_eq!(res.get("health").and_then(JsonValue::as_str), Some("READY"));

    let store2 = fx_lib.root.join("store2");
    let est = estimate_build(&lib_repo, 1000).expect("estimate");
    let coord = BuildCoordinator::new();
    let outcome = coord.wait_for_read_ms(&lib_repo, &store2, est, u64::MAX, false);
    assert!(
        matches!(outcome, ReadBuildWaitOutcome::Completed),
        "wait_for_read_ms(u64::MAX) must complete cleanly without panicking"
    );
}

#[test]
fn mr1_28_atlas_background_warm_uses_no_window_and_cleans_up_before_drop() {
    let fx = Scratch::new("mr1-28-bg");
    let repo = fx.init_repo();
    let repo_str = repo.to_string_lossy().into_owned();
    let out = fx.atlas(&[
        "warm",
        "--project-root",
        &repo_str,
        "--background",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "atlas warm --background failed: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("0x800700e8"),
        "ConPTY pipe error leaked to stderr: {stderr}"
    );
    let parsed = JsonValue::parse(String::from_utf8_lossy(&out.stdout).trim())
        .expect("valid JSON from background warm");
    assert_eq!(
        parsed.get("status").and_then(JsonValue::as_str),
        Some("indexing"),
        "expected indexing envelope: {parsed}"
    );

    wait_for_store_idle(&repo.join(".atlas"));
}

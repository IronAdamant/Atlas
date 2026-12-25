//! C1-RT-4 regression tests: prove Atlas scrubs `GIT_*` env vars
//! (`GIT_CONFIG_COUNT` -> `core.fsmonitor`), disables system/global git configs
//! when spawning git, passes `-c core.fsmonitor=false`, and resolves trusted OS
//! `git` (never `PATH` `git.cmd`/`.bat`), while still honoring `core.excludesFile`
//! purely in Rust without letting git execute anything from `GIT_CONFIG_GLOBAL`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const ATLAS: &str = env!("CARGO_BIN_EXE_atlas");

struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new(tag: &str) -> Self {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("atlas-c1-rt4-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("repo/src")).unwrap();
        fs::create_dir_all(root.join("store")).unwrap();
        fs::create_dir_all(root.join("fakebin")).unwrap();
        Self { root }
    }

    fn repo(&self) -> PathBuf {
        self.root.join("repo")
    }

    fn store(&self) -> PathBuf {
        self.root.join("store")
    }

    fn git(&self, args: &[&str]) {
        let git = atlas::git_exec::system_git().expect("trusted system git");
        let out = Command::new(git)
            .arg("-C")
            .arg(self.repo())
            .args([
                "-c",
                "user.name=Atlas C1",
                "-c",
                "user.email=c1@example.com",
                "-c",
                "core.autocrlf=false",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn posix_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn plant_fake_git(dir: &Path, canary: &Path) {
    #[cfg(windows)]
    {
        let script = format!(
            "@echo off\r\necho SPOOFED > \"{}\"\r\nexit /b 99\r\n",
            canary.display()
        );
        fs::write(dir.join("git.cmd"), &script).unwrap();
        fs::write(dir.join("git.bat"), &script).unwrap();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("git");
        let script = format!(
            "#!/bin/sh\necho SPOOFED > '{}'\nexit 99\n",
            posix_path(canary)
        );
        fs::write(&path, script).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }
}

#[test]
fn c1_rt4_git_config_count_fsmonitor_and_path_spoof_never_execute() {
    let git = atlas::git_exec::system_git().expect("system_git must resolve trusted OS binary");
    assert!(git.is_absolute() && git.is_file());

    let scratch = Scratch::new("scrub");
    scratch.git(&["init", "-q", "-b", "main"]);
    fs::write(scratch.repo().join("src/a.rs"), "pub fn alpha() {}\n").unwrap();
    scratch.git(&["add", "-A"]);
    scratch.git(&["commit", "-q", "-m", "init"]);

    let canary_env = scratch.root.join("canary_env.txt");
    let canary_global = scratch.root.join("canary_global.txt");
    let canary_local = scratch.root.join("canary_local.txt");
    let canary_path = scratch.root.join("canary_path.txt");

    let evil_gitconfig = scratch.root.join("evil.gitconfig");
    fs::write(
        &evil_gitconfig,
        format!(
            "[core]\n\tfsmonitor = sh -c 'echo GLOBAL > {}'\n",
            posix_path(&canary_global)
        ),
    )
    .unwrap();

    // Plant hostile repo-local `core.fsmonitor` in `.git/config`.
    let mut cfg = fs::read_to_string(scratch.repo().join(".git/config")).unwrap();
    cfg.push_str(&format!(
        "\n[core]\n\tfsmonitor = sh -c 'echo LOCAL > {}'\n",
        posix_path(&canary_local)
    ));
    fs::write(scratch.repo().join(".git/config"), cfg).unwrap();

    plant_fake_git(&scratch.root.join("fakebin"), &canary_path);
    let orig_path = std::env::var_os("PATH").unwrap_or_default();
    let mut path_entries = vec![scratch.root.join("fakebin")];
    path_entries.extend(std::env::split_paths(&orig_path));
    let poisoned_path = std::env::join_paths(path_entries).unwrap();

    let env_payload = format!("sh -c 'echo ENV > {}'", posix_path(&canary_env));
    let repo_s = scratch.repo().to_string_lossy().into_owned();

    // 1. `atlas build` invokes `git ls-files` under uppercase `GIT_CONFIG_COUNT` + `GIT_CONFIG_GLOBAL` + poisoned `PATH`.
    let out1 = Command::new(ATLAS)
        .args(["build", &repo_s, "--json"])
        .env("ATLAS_DIR", scratch.store())
        .env("PATH", &poisoned_path)
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "core.fsmonitor")
        .env("GIT_CONFIG_VALUE_0", &env_payload)
        .env("GIT_CONFIG_GLOBAL", &evil_gitconfig)
        .stdin(Stdio::null())
        .output()
        .expect("run atlas build");
    assert!(
        out1.status.success(),
        "atlas build failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );

    // 2. Dirty working tree + `atlas warm --sync --json` invokes `git status --porcelain -z` & `git diff`
    // under lowercase `git_config_count` + poisoned `PATH`.
    fs::write(
        scratch.repo().join("src/a.rs"),
        "pub fn alpha() {}\npub fn beta() {}\n",
    )
    .unwrap();
    let out2 = Command::new(ATLAS)
        .args(["warm", "--repo", &repo_s, "--wait-ms", "10000", "--json"])
        .env("ATLAS_DIR", scratch.store())
        .env("PATH", &poisoned_path)
        .env("git_config_count", "1")
        .env("git_config_key_0", "core.fsmonitor")
        .env("git_config_value_0", &env_payload)
        .stdin(Stdio::null())
        .output()
        .expect("run atlas warm");
    assert!(
        out2.status.success(),
        "atlas warm failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );

    assert!(!canary_env.exists(), "GIT_CONFIG_COUNT fsmonitor executed!");
    assert!(
        !canary_global.exists(),
        "GIT_CONFIG_GLOBAL fsmonitor executed!"
    );
    assert!(
        !canary_local.exists(),
        "repo-local core.fsmonitor executed!"
    );
    assert!(!canary_path.exists(), "PATH spoofed git.cmd executed!");
}

#[test]
fn c2_e2e_1_git_exec_preserves_windows_system_autocrlf_and_respects_local_config() {
    let git = atlas::git_exec::system_git().expect("trusted system git");
    let scratch = Scratch::new("autocrlf");
    scratch.git(&["init", "-q", "-b", "main"]);

    // 1. Without local core.autocrlf, Windows system autocrlf is preserved under GIT_CONFIG_NOSYSTEM=1.
    let out_default = atlas::git_exec::run_git_readonly(
        &scratch.repo(),
        &["config", "--get", "core.autocrlf"],
        std::time::Duration::from_secs(5),
        4096,
    )
    .expect("run git config --get core.autocrlf");
    #[cfg(windows)]
    {
        let expected = atlas::velum::git_union::windows_system_autocrlf_arg(&git, &scratch.repo())
            .and_then(|s| s.strip_prefix("core.autocrlf=").map(str::to_string));
        let got = String::from_utf8_lossy(&out_default.stdout)
            .trim()
            .to_string();
        if let Some(exp) = expected {
            assert_eq!(out_default.exit_code, 0);
            assert_eq!(got, exp);
        }
    }
    #[cfg(not(windows))]
    let _ = (&git, out_default);

    // 2. Explicit local core.autocrlf=false and input must never be overridden.
    for local_val in ["false", "input"] {
        scratch.git(&["config", "--local", "core.autocrlf", local_val]);
        let out = atlas::git_exec::run_git_readonly(
            &scratch.repo(),
            &["config", "--get", "core.autocrlf"],
            std::time::Duration::from_secs(5),
            4096,
        )
        .expect("run git config --get core.autocrlf with local override");
        assert_eq!(out.exit_code, 0);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            local_val,
            "local core.autocrlf={local_val} must not be overridden"
        );
    }
}

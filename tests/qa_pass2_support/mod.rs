//! Shared isolated temp-repo and MCP test harness for Pass #2 regression suites.

#![allow(dead_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use atlas::velum::crypto::id_hex;
use atlas::velum::json::JsonValue;

pub const ATLAS: &str = env!("CARGO_BIN_EXE_atlas");
pub const ATLAS_MCP: &str = env!("CARGO_BIN_EXE_atlas-mcp");

pub struct Scratch {
    pub root: PathBuf,
}

impl Scratch {
    pub fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!("atlas-p2-{tag}-{}", id_hex(6)));
        fs::create_dir_all(root.join("repo")).unwrap();
        fs::write(root.join("gitconfig"), "").unwrap();
        Self { root }
    }

    pub fn repo(&self) -> PathBuf {
        self.root.join("repo")
    }

    pub fn write(&self, rel: &str, content: &str) {
        let full = self.repo().join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, content).unwrap();
    }

    pub fn write_bytes(&self, rel: &str, bytes: &[u8]) {
        let full = self.repo().join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, bytes).unwrap();
    }

    pub fn git(&self, args: &[&str]) {
        let out = Command::new("git")
            .arg("-C")
            .arg(self.repo())
            .args([
                "-c",
                "user.name=Atlas QA2",
                "-c",
                "user.email=qa2@example.com",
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
    }

    pub fn atlas(&self, args: &[&str]) -> Output {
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

    pub fn mcp_requests(&self, project_root: &Path, requests: &[JsonValue]) -> Vec<JsonValue> {
        let mut child = Command::new(ATLAS_MCP)
            .arg("--project-root")
            .arg(project_root)
            .env_remove("ATLAS_DIR")
            .env("GIT_CONFIG_GLOBAL", self.root.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&self.root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn atlas-mcp");
        {
            let stdin = child.stdin.as_mut().unwrap();
            for req in requests {
                writeln!(stdin, "{}", req.to_json_string()).unwrap();
            }
        }
        let out = child.wait_with_output().expect("wait atlas-mcp");
        assert!(
            out.status.success(),
            "atlas-mcp failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| JsonValue::parse(l).expect("valid MCP JSON-RPC line"))
            .collect()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub fn tool_call_req(id: i64, name: &str, args: JsonValue) -> JsonValue {
    JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(id)),
        ("method", JsonValue::Str("tools/call".into())),
        (
            "params",
            JsonValue::object(vec![
                ("name", JsonValue::Str(name.into())),
                ("arguments", args),
            ]),
        ),
    ])
}

pub fn resource_read_req(id: i64, uri: &str) -> JsonValue {
    JsonValue::object(vec![
        ("jsonrpc", JsonValue::Str("2.0".into())),
        ("id", JsonValue::Int(id)),
        ("method", JsonValue::Str("resources/read".into())),
        (
            "params",
            JsonValue::object(vec![("uri", JsonValue::Str(uri.into()))]),
        ),
    ])
}

pub fn extract_tool_text(resp: &JsonValue) -> (String, bool) {
    let res = resp.get("result").expect("tool result");
    let is_err = res
        .get("isError")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let text = res
        .get("content")
        .and_then(JsonValue::as_array)
        .and_then(|a| a.first())
        .and_then(|c| c.get("text"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    (text, is_err)
}

pub fn strip_stored_data_fence(raw: &str) -> &str {
    assert!(
        raw.starts_with("<stored-data>\n"),
        "missing open fence: {raw}"
    );
    assert!(
        raw.ends_with("\n</stored-data>"),
        "missing close fence: {raw}"
    );
    &raw["<stored-data>\n".len()..raw.len() - "\n</stored-data>".len()]
}

pub fn create_dir_link(link: &Path, target: &Path) -> bool {
    #[cfg(windows)]
    {
        Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

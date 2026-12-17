//! Build cost estimation and persisted `<store>/build-state.json` state for Atlas.

use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use crate::build_jobs::is_build_lock_active;
use crate::detect::estimate_corpus_files;
use crate::hooks::BuildSummary;
use crate::types::now_ms;
use crate::velum::json::JsonValue;

pub(crate) const BUILD_STATE_FILE: &str = "build-state.json";

/// Rough cost estimate for building a repository graph, computed from its file count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildEstimate {
    pub files: usize,
    pub seconds: u64,
    pub memory_mb: u64,
    pub disk_mb: u64,
}

impl BuildEstimate {
    pub fn from_file_count(files: usize) -> Self {
        let f = files as f64;
        // Calibrated from a 1,845-file / ~400k-LOC workspace measurement (~163s, 687 MB RAM, 56 MB disk).
        let seconds = (f * 0.08).ceil().max(1.0) as u64;
        let memory_mb = (f * 0.35 + 32.0).ceil() as u64;
        let disk_mb = (f * 0.03 + 1.0).ceil() as u64;
        Self {
            files,
            seconds,
            memory_mb,
            disk_mb,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("files", JsonValue::Int(self.files as i64)),
            ("seconds", JsonValue::Int(self.seconds as i64)),
            ("memory_mb", JsonValue::Int(self.memory_mb as i64)),
            ("disk_mb", JsonValue::Int(self.disk_mb as i64)),
        ])
    }

    pub(crate) fn from_json(v: &JsonValue) -> Self {
        Self {
            files: v.get("files").and_then(JsonValue::as_u64).unwrap_or(0) as usize,
            seconds: v.get("seconds").and_then(JsonValue::as_u64).unwrap_or(1),
            memory_mb: v.get("memory_mb").and_then(JsonValue::as_u64).unwrap_or(32),
            disk_mb: v.get("disk_mb").and_then(JsonValue::as_u64).unwrap_or(1),
        }
    }
}

/// Computes a fast cost estimate for `repo_root` without reading file contents.
pub fn estimate_build(repo_root: &Path, max_files: usize) -> Result<BuildEstimate, String> {
    if repo_root.is_file() {
        return Err(format!(
            "'{}' is a file, not a directory: pass a repository or folder path",
            repo_root.display()
        ));
    }
    if !repo_root.exists() {
        return Err(format!("path does not exist: {}", repo_root.display()));
    }
    if !repo_root.is_dir() {
        return Err(format!("path is not a directory: {}", repo_root.display()));
    }
    let files = estimate_corpus_files(repo_root, max_files)?;
    Ok(BuildEstimate::from_file_count(files))
}

/// Formats a duration in seconds as a short plain-English phrase (e.g. `"5 s"`, `"2 min"`).
pub fn format_duration_human(secs: u64) -> String {
    let s = secs.max(1);
    if s < 60 {
        format!("{s} s")
    } else if s < 3600 {
        let mins = s.div_ceil(60);
        format!("{mins} min")
    } else {
        let hours = s / 3600;
        let mins = (s % 3600).div_ceil(60);
        if mins == 0 {
            format!("{hours} h")
        } else {
            format!("{hours} h {mins} min")
        }
    }
}

/// Summary report stored in `build-state.json` and returned by `atlas_build` on completion.
#[derive(Debug, Clone)]
pub struct BuildJobReport {
    pub files: usize,
    pub nodes: usize,
    pub edges: usize,
    pub communities: usize,
    pub seconds: u64,
    pub skipped_sensitive: usize,
    pub analysed_at: String,
    pub analysed_commit: Option<String>,
}

impl BuildJobReport {
    pub fn from_summary(summary: &BuildSummary) -> Self {
        Self {
            files: summary.file_count,
            nodes: summary.node_count,
            edges: summary.edge_count,
            communities: summary.community_count,
            seconds: (summary.duration_ms + 500) / 1000,
            skipped_sensitive: summary.skipped_sensitive,
            analysed_at: summary.analysed_at.clone(),
            analysed_commit: summary.analysed_commit.clone(),
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("files", JsonValue::Int(self.files as i64)),
            ("nodes", JsonValue::Int(self.nodes as i64)),
            ("edges", JsonValue::Int(self.edges as i64)),
            ("communities", JsonValue::Int(self.communities as i64)),
            ("seconds", JsonValue::Int(self.seconds as i64)),
            (
                "skipped_sensitive",
                JsonValue::Int(self.skipped_sensitive as i64),
            ),
            ("analysed_at", JsonValue::Str(self.analysed_at.clone())),
            (
                "analysed_commit",
                match &self.analysed_commit {
                    Some(sha) => JsonValue::Str(sha.clone()),
                    None => JsonValue::Null,
                },
            ),
        ])
    }

    pub(crate) fn from_json(v: &JsonValue) -> Option<Self> {
        Some(Self {
            files: v.get("files").and_then(JsonValue::as_u64)? as usize,
            nodes: v.get("nodes").and_then(JsonValue::as_u64)? as usize,
            edges: v.get("edges").and_then(JsonValue::as_u64)? as usize,
            communities: v.get("communities").and_then(JsonValue::as_u64)? as usize,
            seconds: v.get("seconds").and_then(JsonValue::as_u64)?,
            skipped_sensitive: v
                .get("skipped_sensitive")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as usize,
            analysed_at: v
                .get("analysed_at")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
            analysed_commit: v
                .get("analysed_commit")
                .and_then(JsonValue::as_str)
                .map(ToString::to_string),
        })
    }
}

/// On-disk build job state persisted at `<store>/build-state.json`.
#[derive(Debug, Clone)]
pub struct PersistedBuildState {
    pub state: String,
    pub pid: u32,
    pub started_ms: i64,
    pub finished_ms: Option<i64>,
    pub duration_ms: Option<u64>,
    pub estimate: BuildEstimate,
    pub report: Option<BuildJobReport>,
    pub error: Option<String>,
}

impl PersistedBuildState {
    pub fn elapsed_seconds(&self) -> u64 {
        let end = self.finished_ms.unwrap_or_else(now_ms);
        (end.saturating_sub(self.started_ms).max(0) as u64) / 1000
    }

    pub(crate) fn to_json(&self) -> JsonValue {
        JsonValue::object(vec![
            ("state", JsonValue::Str(self.state.clone())),
            ("pid", JsonValue::Int(self.pid as i64)),
            ("started_ms", JsonValue::Int(self.started_ms)),
            (
                "finished_ms",
                match self.finished_ms {
                    Some(v) => JsonValue::Int(v),
                    None => JsonValue::Null,
                },
            ),
            (
                "duration_ms",
                match self.duration_ms {
                    Some(v) => JsonValue::Int(v as i64),
                    None => JsonValue::Null,
                },
            ),
            ("estimate", self.estimate.to_json()),
            (
                "report",
                match &self.report {
                    Some(r) => r.to_json(),
                    None => JsonValue::Null,
                },
            ),
            (
                "error",
                match &self.error {
                    Some(e) => JsonValue::Str(e.clone()),
                    None => JsonValue::Null,
                },
            ),
        ])
    }

    pub(crate) fn from_json(v: &JsonValue) -> Option<Self> {
        let state = v.get("state").and_then(JsonValue::as_str)?.to_string();
        let pid = v.get("pid").and_then(JsonValue::as_u64).unwrap_or(0) as u32;
        let started_ms = v.get("started_ms").and_then(JsonValue::as_i64).unwrap_or(0);
        let finished_ms = v.get("finished_ms").and_then(JsonValue::as_i64);
        let duration_ms = v.get("duration_ms").and_then(JsonValue::as_u64);
        let estimate = v
            .get("estimate")
            .map(BuildEstimate::from_json)
            .unwrap_or_else(|| BuildEstimate::from_file_count(0));
        let report = v.get("report").and_then(BuildJobReport::from_json);
        let error = v
            .get("error")
            .and_then(JsonValue::as_str)
            .map(ToString::to_string);
        Some(Self {
            state,
            pid,
            started_ms,
            finished_ms,
            duration_ms,
            estimate,
            report,
            error,
        })
    }
}

pub(crate) fn write_state_atomic(store: &Path, state: &PersistedBuildState) {
    let _ = fs::create_dir_all(store);
    let target = store.join(BUILD_STATE_FILE);
    let tmp = store.join(format!(
        "{BUILD_STATE_FILE}.tmp-{}-{}",
        std::process::id(),
        now_ms()
    ));
    let payload = state.to_json().to_json_string();
    if fs::write(&tmp, payload.as_bytes()).is_ok() {
        for attempt in 0..5u8 {
            if fs::rename(&tmp, &target).is_ok() {
                return;
            }
            if attempt < 4 {
                thread::sleep(Duration::from_millis(25 * (attempt as u64 + 1)));
            }
        }
        let _ = fs::write(&target, payload.as_bytes());
        let _ = fs::remove_file(&tmp);
    }
}

/// Records a completed CLI/inline build into `<store>/build-state.json` so subsequent
/// reads know how fast the last build was and clear any prior failure state.
pub fn record_completed_build(store: &Path, summary: &BuildSummary) {
    let now = now_ms();
    let started = now.saturating_sub(summary.duration_ms as i64);
    let state = PersistedBuildState {
        state: "done".to_string(),
        pid: std::process::id(),
        started_ms: started,
        finished_ms: Some(now),
        duration_ms: Some(summary.duration_ms),
        estimate: BuildEstimate::from_file_count(summary.file_count),
        report: Some(BuildJobReport::from_summary(summary)),
        error: None,
    };
    write_state_atomic(store, &state);
}

/// Reads `<store>/build-state.json`, ignoring a stale `"running"` entry whose lock expired
/// or whose owning process is no longer alive.
pub fn read_build_state(store: &Path) -> Option<PersistedBuildState> {
    let raw = fs::read_to_string(store.join(BUILD_STATE_FILE)).ok()?;
    let val = JsonValue::parse(&raw).ok()?;
    let parsed = PersistedBuildState::from_json(&val)?;
    if parsed.state == "running" && !is_build_lock_active(store) {
        return None;
    }
    Some(parsed)
}

/// Returns the last completed build duration in milliseconds, if recorded.
pub fn last_build_duration_ms(store: &Path) -> Option<u64> {
    let st = read_build_state(store)?;
    if st.state == "done" {
        st.duration_ms
    } else {
        None
    }
}

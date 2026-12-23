#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let p = std::env::temp_dir().join(format!(
        "cmd-guard-test-{}-{}-{}-{}",
        tag,
        std::process::id(),
        nanos,
        n
    ));
    std::fs::create_dir_all(&p).expect("create temp dir");
    p
}

pub fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent");
    }
    std::fs::write(path, content).expect("write file");
}

pub fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_cmd-guard")
}

pub struct BinOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn run_bin(
    args: &[&str],
    stdin: Option<&str>,
    envs: &[(&str, &str)],
    cwd: Option<&Path>,
) -> BinOutput {
    let mut cmd = Command::new(bin());
    cmd.args(args);
    cmd.env("CMD_GUARD_POLICY", "");
    cmd.env("CMD_GUARD_AUDIT_DIR", "");
    cmd.env_remove("CMD_GUARD_LLM_API_KEY");
    for (k, v) in envs {
        if v.is_empty() {
            cmd.env_remove(k);
        } else {
            cmd.env(k, v);
        }
    }
    if let Some(c) = cwd {
        cmd.current_dir(c);
    }
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn cmd-guard");
    if let Some(input) = stdin {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(input.as_bytes())
            .expect("write stdin");
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("wait cmd-guard");
    BinOutput {
        status: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    }
}

/// 最小离线 policy：不配置 LLM base_url。
pub const OFFLINE_POLICY: &str = r#"
[defaults]
decision = "allow"
llm_review = true
bash_only = true

[deny]
patterns = []
disabled = []

[allow]
patterns = []
disabled = []

[llm]
base_url = ""
model = "test-model"
api_key_env = "CMD_GUARD_LLM_API_KEY"
timeout_ms = 500
api_style = "openai"
max_tokens = 64

[audit]
dir = ""
enabled = true
"#;

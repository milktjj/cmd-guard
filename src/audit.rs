//! 追加 JSONL 审计日志（按 UTC 日期轮转、写失败不阻塞主流程、敏感信息打码）。

use crate::decision::{Decision, Source};
use crate::guardian::{RiskLevel, UserAuthorization};
use crate::rules::Policy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: String,
    pub session_id: String,
    pub cwd: String,
    pub tool_name: String,
    pub command: String,
    pub decision: Decision,
    pub source: Source,
    pub rule: Option<String>,
    pub reason: String,
    pub elapsed_ms: u64,
    /// Guardian 风险分级（可选；旧审计记录无此字段，保持向后兼容）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<RiskLevel>,
    /// Guardian 用户授权评分（可选；向后兼容）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_authorization: Option<UserAuthorization>,
}

impl AuditEntry {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cwd: impl Into<String>,
        session_id: impl Into<String>,
        tool_name: impl Into<String>,
        command: &str,
        decision: Decision,
        source: Source,
        rule: Option<String>,
        reason: &str,
        elapsed_ms: u64,
    ) -> Self {
        AuditEntry {
            ts: now_rfc3339(),
            session_id: session_id.into(),
            cwd: cwd.into(),
            tool_name: tool_name.into(),
            command: mask_sensitive(&truncate_chars(command, 4000)),
            decision,
            source,
            rule,
            reason: mask_sensitive(&truncate_chars(reason, 1000)),
            elapsed_ms,
            risk_level: None,
            user_authorization: None,
        }
    }

    /// 附加 Guardian 分级信息（不改变命令/理由的打码策略）。
    pub fn with_guardian_assessment(
        mut self,
        risk_level: Option<RiskLevel>,
        user_authorization: Option<UserAuthorization>,
    ) -> Self {
        self.risk_level = risk_level;
        self.user_authorization = user_authorization;
        self
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

/// 解析审计目录：env CMD_GUARD_AUDIT_DIR > policy.audit.dir > ~/.orca/cmd-guard。
pub fn resolve_audit_dir(policy: &Policy) -> PathBuf {
    if let Ok(dir) = std::env::var("CMD_GUARD_AUDIT_DIR") {
        let t = dir.trim();
        if !t.is_empty() {
            return expand_home(t);
        }
    }
    let cfg = policy.audit.dir.trim();
    if !cfg.is_empty() {
        return expand_home(cfg);
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".orca/cmd-guard");
    }
    PathBuf::from(".orca/cmd-guard")
}

fn expand_home(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(p)
}

pub fn audit_disabled_by_env() -> bool {
    std::env::var("CMD_GUARD_AUDIT_DISABLE")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// 追加一条审计记录。失败只返回 Err 供调用方写 stderr，不影响 stdout 判定。
pub fn append_entry(policy: &Policy, entry: &AuditEntry) -> Result<PathBuf, String> {
    if !policy.audit.enabled || audit_disabled_by_env() {
        return Ok(PathBuf::new());
    }
    let dir = resolve_audit_dir(policy);
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("创建审计目录 {} 失败: {}", dir.display(), e))?;
    let date = entry.ts.get(0..10).unwrap_or("1970-01-01").to_string();
    let path = dir.join(format!("audit-{}.jsonl", date));
    let line = serde_json::to_string(entry).map_err(|e| format!("序列化审计记录失败: {}", e))?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("打开审计文件 {} 失败: {}", path.display(), e))?;
    writeln!(f, "{}", line).map_err(|e| format!("写审计文件 {} 失败: {}", path.display(), e))?;
    Ok(path)
}

/// 读取目录下所有 audit-*.jsonl，按文件名排序（即时间顺序）返回解析成功的记录。
pub fn read_entries(dir: &Path) -> Vec<serde_json::Value> {
    let mut files: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n.starts_with("audit-") && n.ends_with(".jsonl"))
                    .unwrap_or(false)
            })
            .collect(),
        Err(_) => return Vec::new(),
    };
    files.sort();
    let mut out = Vec::new();
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                out.push(v);
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 时间：UTC，无外部依赖
// ---------------------------------------------------------------------------

pub fn now_unix() -> (u64, u32) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs(), d.subsec_millis()),
        Err(_) => (0, 0),
    }
}

/// 公历日期换算（Howard Hinnant civil_from_days）。
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn utc_ymd(secs: u64) -> (i64, u32, u32) {
    let days = (secs / 86_400) as i64;
    civil_from_days(days)
}

pub fn now_rfc3339() -> String {
    let (secs, millis) = now_unix();
    let (y, m, d) = utc_ymd(secs);
    let sod = secs % 86_400;
    let hh = sod / 3600;
    let mm = (sod % 3600) / 60;
    let ss = sod % 60;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y, m, d, hh, mm, ss, millis
    )
}

pub fn today_utc_date() -> String {
    let (secs, _) = now_unix();
    let (y, m, d) = utc_ymd(secs);
    format!("{:04}-{:02}-{:02}", y, m, d)
}

// ---------------------------------------------------------------------------
// 敏感打码
// ---------------------------------------------------------------------------

struct MaskPatterns {
    bearer: Regex,
    kv: Regex,
    tokens: Regex,
    url_cred: Regex,
}

fn mask_patterns() -> &'static MaskPatterns {
    static P: OnceLock<MaskPatterns> = OnceLock::new();
    P.get_or_init(|| MaskPatterns {
        bearer: Regex::new(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}").unwrap(),
        kv: Regex::new(
            r#"(?i)\b((?:api[_-]?key|token|secret|password|passwd|authorization|access[_-]?key|private[_-]?key|client[_-]?secret)\s*[=:]\s*)("[^"]*"|'[^']*'|\S+)"#,
        )
        .unwrap(),
        tokens: Regex::new(
            r"(?:sk-[A-Za-z0-9_-]{10,}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|xox[baprs]-[A-Za-z0-9-]{8,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})",
        )
        .unwrap(),
        url_cred: Regex::new(r"(://[^/\s:@]+:)[^/\s@]+@").unwrap(),
    })
}

/// 把命令/理由中的密钥、令牌、Bearer、URL 密码替换为 `***`。
pub fn mask_sensitive(input: &str) -> String {
    let p = mask_patterns();
    let s = p.bearer.replace_all(input, "${1}***");
    let s = p.kv.replace_all(&s, "${1}***");
    let s = p.tokens.replace_all(&s, "***");
    let s = p.url_cred.replace_all(&s, "${1}***@");
    s.into_owned()
}

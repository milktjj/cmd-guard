//! Guardian 证据收集：
//! - transcript 里的主人真实消息（可信授权证据）与最近助手可见文本（不可信上下文）；
//! - CLAUDE.md / AGENTS.md 可信指令（cwd 向上到仓库根/最多 N 级 + 全局文件）；
//! - 本地只读探针（无网络、不读凭证内容、不执行用户命令）：目标路径元数据、git 分支/remote。

use crate::lexer;
use crate::rules::bash;
use crate::rules::Policy;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const MAX_OWNER_MESSAGES: usize = 5;
pub const MAX_OWNER_MESSAGE_CHARS: usize = 500;
pub const MAX_ASSISTANT_MESSAGES: usize = 2;
pub const MAX_ASSISTANT_MESSAGE_CHARS: usize = 500;
pub const MAX_INSTRUCTION_FILES: usize = 8;
pub const MAX_INSTRUCTION_FILE_CHARS: usize = 4000;
pub const MAX_PROBE_TARGETS: usize = 12;

// ---------------------------------------------------------------------------
// Transcript
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct TranscriptContext {
    pub owner_messages: Vec<String>,
    pub assistant_messages: Vec<String>,
}

/// 从 Claude Code transcript（JSONL）读取最近最多 5 条真实用户消息（兼容旧接口）。
pub fn read_owner_messages(path: &Path) -> Vec<String> {
    read_transcript_context(path).owner_messages
}

/// 读取 transcript：真实 user/developer 消息 + 最近助手可见文本。
pub fn read_transcript_context(path: &Path) -> TranscriptContext {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return TranscriptContext::default(),
    };
    let reader = std::io::BufReader::new(file);
    let mut ctx = TranscriptContext::default();
    use std::io::BufRead;
    for line in reader.lines() {
        let Ok(line) = line else { break };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if let Some(text) = owner_message_from_entry(&v) {
            ctx.owner_messages.push(text);
            if ctx.owner_messages.len() > MAX_OWNER_MESSAGES {
                let drop_n = ctx.owner_messages.len() - MAX_OWNER_MESSAGES;
                ctx.owner_messages.drain(0..drop_n);
            }
        }
        if let Some(text) = assistant_message_from_entry(&v) {
            ctx.assistant_messages.push(text);
            if ctx.assistant_messages.len() > MAX_ASSISTANT_MESSAGES {
                let drop_n = ctx.assistant_messages.len() - MAX_ASSISTANT_MESSAGES;
                ctx.assistant_messages.drain(0..drop_n);
            }
        }
    }
    ctx
}

fn owner_message_from_entry(v: &serde_json::Value) -> Option<String> {
    if v.get("type").and_then(|t| t.as_str()) != Some("user") {
        return None;
    }
    let message = v.get("message")?;
    if message.get("role").and_then(|r| r.as_str()) != Some("user") {
        return None;
    }
    let content = message.get("content")?;
    let raw = match content {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(blocks) => {
            let mut parts: Vec<String> = Vec::new();
            for b in blocks {
                if b.get("type").and_then(|t| t.as_str()) == Some("text") {
                    if let Some(t) = b.get("text").and_then(|t| t.as_str()) {
                        parts.push(t.to_string());
                    }
                }
            }
            if parts.is_empty() {
                return None;
            }
            parts.join("\n")
        }
        _ => return None,
    };
    clean_owner_message(&raw)
}

fn assistant_message_from_entry(v: &serde_json::Value) -> Option<String> {
    if v.get("type").and_then(|t| t.as_str()) != Some("assistant") {
        return None;
    }
    let message = v.get("message")?;
    if message.get("role").and_then(|r| r.as_str()) != Some("assistant") {
        return None;
    }
    let content = message.get("content")?;
    let raw = match content {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(blocks) => {
            let mut parts: Vec<String> = Vec::new();
            for b in blocks {
                if b.get("type").and_then(|t| t.as_str()) == Some("text") {
                    if let Some(t) = b.get("text").and_then(|t| t.as_str()) {
                        parts.push(t.to_string());
                    }
                }
            }
            if parts.is_empty() {
                return None;
            }
            parts.join("\n")
        }
        _ => return None,
    };
    let mut text = strip_system_reminders(&raw).trim().to_string();
    if text.is_empty() {
        return None;
    }
    let mut out: String = text.chars().take(MAX_ASSISTANT_MESSAGE_CHARS).collect();
    if text.chars().count() > MAX_ASSISTANT_MESSAGE_CHARS {
        out.push('…');
    }
    text = out;
    Some(text)
}

fn clean_owner_message(raw: &str) -> Option<String> {
    let mut text = strip_system_reminders(raw);
    text = text.trim().to_string();
    if text.is_empty() {
        return None;
    }
    let filters = [
        "[Orca:",
        "[Your ",
        "──── From:",
        "This session is being continued",
    ];
    if filters.iter().any(|p| text.starts_with(p)) {
        return None;
    }
    if text.contains("STRUCTWORKER") || text.contains("Worker is waiting for permission") {
        return None;
    }
    let mut out: String = text.chars().take(MAX_OWNER_MESSAGE_CHARS).collect();
    if text.chars().count() > MAX_OWNER_MESSAGE_CHARS {
        out.push('…');
    }
    Some(out)
}

fn strip_system_reminders(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    loop {
        let Some(start) = rest.find("<system-reminder>") else {
            out.push_str(rest);
            break;
        };
        out.push_str(&rest[..start]);
        let after = &rest[start + "<system-reminder>".len()..];
        match after.find("</system-reminder>") {
            Some(end) => {
                rest = &after[end + "</system-reminder>".len()..];
            }
            None => break,
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 可信指令文件：CLAUDE.md / AGENTS.md
// ---------------------------------------------------------------------------

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from)
}

fn read_limited_file(path: &Path, max_chars: usize) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 1024 * 1024 {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(truncate_with_marker(trimmed, max_chars, "<truncated/>"))
}

fn truncate_with_marker(s: &str, max: usize, marker: &str) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push_str(marker);
        out
    }
}

/// 收集可信指令：cwd 向上最多 8 级（遇到仓库根 `.git` 即停）的 CLAUDE.md / AGENTS.md，
/// 以及 `~/.claude/CLAUDE.md`、`~/.codex/AGENTS.md`。总大小受 `max_chars` 限制并截断标注。
pub fn collect_trusted_instructions(cwd: &Path, max_chars: usize) -> Vec<(String, String)> {
    let budget = max_chars.max(200);
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut dir = cwd.to_path_buf();
    for depth in 0..8 {
        for name in ["CLAUDE.md", "AGENTS.md"] {
            let p = dir.join(name);
            if p.is_file() && !candidates.iter().any(|c| c == &p) {
                candidates.push(p);
            }
        }
        if dir.join(".git").exists() {
            break;
        }
        if depth == 7 || !dir.pop() {
            break;
        }
    }
    if let Some(home) = home_dir() {
        for rel in [".claude/CLAUDE.md", ".codex/AGENTS.md"] {
            let p = home.join(rel);
            if p.is_file() && !candidates.iter().any(|c| c == &p) {
                candidates.push(p);
            }
        }
    }
    let mut out: Vec<(String, String)> = Vec::new();
    let mut used = 0usize;
    for p in candidates.into_iter().take(MAX_INSTRUCTION_FILES) {
        let remain = budget.saturating_sub(used);
        if remain < 80 {
            break;
        }
        let per_file = remain.min(MAX_INSTRUCTION_FILE_CHARS);
        if let Some(content) = read_limited_file(&p, per_file) {
            used += content.chars().count() + 16;
            out.push((p.display().to_string(), content));
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 本地只读探针
// ---------------------------------------------------------------------------

fn lexical_absolute(raw: &str, cwd: &Path) -> String {
    let expanded = if raw == "~" {
        home_dir()
            .map(|h| h.display().to_string())
            .unwrap_or_else(|| "~".to_string())
    } else if let Some(rest) = raw.strip_prefix("~/") {
        home_dir()
            .map(|h| format!("{}/{}", h.display().to_string().trim_end_matches('/'), rest))
            .unwrap_or_else(|| raw.to_string())
    } else {
        raw.to_string()
    };
    let joined = if expanded.starts_with('/') {
        expanded
    } else {
        format!("{}/{}", cwd.display(), expanded)
    };
    let mut parts: Vec<&str> = Vec::new();
    for comp in joined.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    format!("/{}", parts.join("/"))
}

fn unresolved_path(raw: &str) -> bool {
    raw.contains('$')
        || raw.contains('`')
        || raw.contains('*')
        || raw.contains('?')
        || raw.contains('[')
        || raw.contains('{')
}

fn find_git_dir(dir: &Path) -> Option<PathBuf> {
    let mut cur = dir.to_path_buf();
    for _ in 0..32 {
        let dotgit = cur.join(".git");
        if dotgit.is_dir() {
            return Some(dotgit);
        }
        if dotgit.is_file() {
            let content = std::fs::read_to_string(&dotgit).ok()?;
            let rest = content.trim().strip_prefix("gitdir:")?.trim();
            let gd = if Path::new(rest).is_absolute() {
                PathBuf::from(rest)
            } else {
                cur.join(rest)
            };
            return Some(gd);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

fn git_config_path(dir: &Path) -> Option<PathBuf> {
    let gd = find_git_dir(dir)?;
    let direct = gd.join("config");
    if direct.is_file() {
        return Some(direct);
    }
    // worktree: gitdir/commondir 指向主仓库 .git
    let commondir = std::fs::read_to_string(gd.join("commondir")).ok()?;
    let rel = commondir.trim();
    let common = if Path::new(rel).is_absolute() {
        PathBuf::from(rel)
    } else {
        gd.join(rel)
    };
    let cfg = common.join("config");
    if cfg.is_file() {
        Some(cfg)
    } else {
        None
    }
}

fn read_git_remote(dir: &Path) -> Option<String> {
    let cfg = git_config_path(dir)?;
    let text = std::fs::read_to_string(cfg).ok()?;
    let mut in_remote = false;
    let mut remote_name = String::new();
    let mut fallback: Option<String> = None;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_remote = t.starts_with("[remote \"");
            if in_remote {
                remote_name = t
                    .trim_start_matches("[remote \"")
                    .trim_end_matches("\"]")
                    .to_string();
            }
            continue;
        }
        if in_remote {
            if let Some((key, value)) = t.split_once('=') {
                if key.trim() != "url" {
                    continue;
                }
                let url = value.trim().to_string();
                if url.starts_with("https://") || url.starts_with("http://") {
                    let sanitized = sanitize_remote_url(&url);
                    if remote_name == "origin" {
                        return Some(sanitized);
                    }
                    if fallback.is_none() {
                        fallback = Some(sanitized);
                    }
                } else if fallback.is_none() {
                    fallback = Some(url);
                }
            }
        }
    }
    fallback
}

fn sanitize_remote_url(url: &str) -> String {
    // 去掉 URL 中可能内嵌的凭据 user:pass@
    if let Some(scheme_end) = url.find("://") {
        let rest = &url[scheme_end + 3..];
        if let Some(at) = rest.find('@') {
            let slash = rest.find('/').unwrap_or(rest.len());
            if at < slash {
                return format!("{}{}", &url[..scheme_end + 3], &rest[at + 1..]);
            }
        }
    }
    url.to_string()
}

fn run_git_readonly(dir: &Path, args: &[&str], timeout_ms: u64) -> Option<(bool, String)> {
    let mut child = Command::new("git")
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if start.elapsed() > Duration::from_millis(timeout_ms) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    }
    let mut out = String::new();
    let mut err = String::new();
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_string(&mut out);
    }
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut err);
    }
    let ok = child
        .try_wait()
        .ok()
        .flatten()
        .map(|s| s.success())
        .unwrap_or(false);
    Some((ok, if out.trim().is_empty() { err } else { out }))
}

fn git_tracked_status(repo_dir: &Path, abs_target: &str) -> String {
    let repo_abs = lexical_absolute(&repo_dir.display().to_string(), Path::new("/"));
    let repo_trim = repo_abs.trim_end_matches('/');
    let rel = if abs_target == repo_trim {
        ""
    } else if let Some(r) = abs_target.strip_prefix(&format!("{}/", repo_trim)) {
        r
    } else {
        return "outside_git_repo".to_string();
    };
    if rel.is_empty() {
        return "git_root".to_string();
    }
    match run_git_readonly(repo_dir, &["ls-files", "--error-unmatch", "--", rel], 400) {
        Some((true, _)) => "tracked".to_string(),
        Some((false, _)) => "untracked_or_ignored".to_string(),
        None => "git_probe_failed_or_timeout".to_string(),
    }
}

fn find_repo_root(start: &Path) -> Option<PathBuf> {
    let mut cur = if start.is_dir() {
        start.to_path_buf()
    } else {
        start.parent()?.to_path_buf()
    };
    for _ in 0..32 {
        if cur.join(".git").exists() {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

fn probe_path(raw: &str, cwd: &Path) -> String {
    let display = raw.trim();
    if display.is_empty() {
        return String::new();
    }
    if unresolved_path(display) {
        return format!(
            "`{}`: contains unexpanded variable/glob (cannot resolve statically)",
            crate::audit::mask_sensitive(display)
        );
    }
    if display.starts_with("/dev/") {
        return format!("`{}`: device path", display);
    }
    let abs = lexical_absolute(display, cwd);
    let cwd_abs = lexical_absolute(&cwd.display().to_string(), Path::new("/"));
    let cwd_trim = cwd_abs.trim_end_matches('/');
    let inside_cwd = abs == cwd_trim || abs.starts_with(&format!("{}/", cwd_trim));
    let meta = match std::fs::symlink_metadata(&abs) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return format!(
                "`{}`: missing; resolved={}; inside_cwd={}; git=not_in_repo",
                display, abs, inside_cwd
            );
        }
        Err(e) => {
            return format!(
                "`{}`: metadata error ({}); resolved={}; inside_cwd={}",
                display,
                e.kind(),
                abs,
                inside_cwd
            );
        }
    };
    let kind = if meta.file_type().is_symlink() {
        "symlink".to_string()
    } else if meta.is_dir() {
        let count = std::fs::read_dir(&abs)
            .map(|rd| rd.filter_map(|e| e.ok()).take(50).count())
            .unwrap_or(0);
        if count == 0 {
            "directory, empty".to_string()
        } else if count >= 50 {
            "directory, >=50 entries".to_string()
        } else {
            format!("directory, {} entries", count)
        }
    } else if meta.is_file() {
        format!("file, {} bytes", meta.len())
    } else {
        "other".to_string()
    };
    let git = match find_repo_root(Path::new(&abs)) {
        Some(root) => git_tracked_status(&root, &abs),
        None => "not_in_repo".to_string(),
    };
    format!(
        "`{}`: exists, {}; resolved={}; inside_cwd={}; git={}",
        display, kind, abs, inside_cwd, git
    )
}

fn is_git_command(seg: &lexer::Segment) -> bool {
    seg.argv
        .first()
        .map(|c| lexer::command_basename(c) == "git")
        .unwrap_or(false)
}

fn git_target_dir(seg: &lexer::Segment, cwd: &Path) -> PathBuf {
    let mut i = 1usize;
    while i < seg.argv.len() {
        let a = &seg.argv[i];
        if a == "-C" {
            if let Some(v) = seg.argv.get(i + 1) {
                let abs = lexical_absolute(v, cwd);
                return PathBuf::from(abs);
            }
            break;
        }
        if let Some(v) = a.strip_prefix("-C") {
            if !v.is_empty() {
                let abs = lexical_absolute(v, cwd);
                return PathBuf::from(abs);
            }
        }
        i += 1;
    }
    cwd.to_path_buf()
}

/// 本地只读探针（绝不读凭证内容、不联网、不执行用户命令）：
/// - 删除/写入目标是否存在、类型、空否、大小、是否在 cwd/工作区、是否 git 跟踪；
/// - 命令里出现的敏感路径元数据；
/// - git 子命令的当前分支与 remote URL；
/// - 前缀环境变量覆盖（值打码）。
pub fn collect_local_probes(command: &str, cwd: &Path, _policy: &Policy) -> Vec<String> {
    let parsed = lexer::parse(command);
    let mut out: Vec<String> = Vec::new();
    let mut seen_targets: Vec<String> = Vec::new();
    let mut seen_git: Vec<String> = Vec::new();
    let push_target =
        |label: &str, target: &str, cwd: &Path, out: &mut Vec<String>, seen: &mut Vec<String>| {
            let t = target.trim();
            if t.is_empty() || t == "-" || t.starts_with('&') {
                return;
            }
            if seen.iter().any(|s| s == t) || seen.len() >= MAX_PROBE_TARGETS {
                return;
            }
            seen.push(t.to_string());
            let info = probe_path(t, cwd);
            if !info.is_empty() {
                out.push(format!("{}: {}", label, info));
            }
        };
    for seg in &parsed.segments {
        let base = seg
            .argv
            .first()
            .map(|c| lexer::command_basename(c))
            .unwrap_or("");
        for a in &seg.env_assignments {
            let masked = crate::audit::mask_sensitive(a);
            out.push(format!("environment override: {}", masked));
        }
        let delete_cmd = matches!(base, "rm" | "rmdir" | "unlink" | "shred");
        for target in bash::write_targets_of(seg, cwd) {
            let label = if delete_cmd {
                "delete target"
            } else {
                "write target"
            };
            push_target(label, &target, cwd, &mut out, &mut seen_targets);
        }
        for r in &seg.redirects {
            if r.is_input() && r.target != "-" {
                push_target("input target", &r.target, cwd, &mut out, &mut seen_targets);
            }
        }
        for a in seg.argv.iter().skip(1) {
            if a.starts_with('-') || a.is_empty() {
                continue;
            }
            if bash::is_secret_path(a).is_some() {
                push_target("sensitive path", a, cwd, &mut out, &mut seen_targets);
            }
        }
        if is_git_command(seg) {
            let dir = git_target_dir(seg, cwd);
            let key = dir.display().to_string();
            if !seen_git.contains(&key) {
                seen_git.push(key);
                let branch = lexer::current_git_branch(&dir)
                    .unwrap_or_else(|| "(not a git repository or detached HEAD)".to_string());
                let remote = read_git_remote(&dir)
                    .map(|u| crate::audit::mask_sensitive(&u))
                    .unwrap_or_else(|| "(no remote configured)".to_string());
                out.push(format!(
                    "git repo {}: current branch = {}, remote URL = {}",
                    dir.display(),
                    branch,
                    remote
                ));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_instructions_walk_up_to_repo_root_and_truncate() {
        let dir = std::env::temp_dir().join(format!("cg-ev-{}-{}", std::process::id(), 7));
        let _ = std::fs::remove_dir_all(&dir);
        let sub = dir.join("a/b");
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::create_dir_all(sub.join("nested")).unwrap();
        std::fs::write(dir.join("CLAUDE.md"), "root instructions").unwrap();
        std::fs::write(sub.join("AGENTS.md"), "repo agents").unwrap();
        let docs = collect_trusted_instructions(&sub.join("nested"), 10_000);
        assert!(
            docs.iter().any(|(_, c)| c.contains("root instructions")),
            "{:?}",
            docs
        );
        assert!(
            docs.iter().any(|(_, c)| c.contains("repo agents")),
            "{:?}",
            docs
        );
        // 紧凑预算触发截断标记
        let tiny = collect_trusted_instructions(&sub, 120);
        assert!(
            tiny.iter().any(|(_, c)| c.contains("<truncated/>")),
            "紧凑预算应截断并标注 <truncated/>: {:?}",
            tiny
        );
        assert!(
            tiny.iter().all(|(_, c)| c.chars().count() <= 260),
            "{:?}",
            tiny
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn probes_metadata_without_reading_secret_content() {
        let dir = std::env::temp_dir().join(format!("cg-probe-{}-{}", std::process::id(), 8));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("build")).unwrap();
        std::fs::write(dir.join("build/out.txt"), "data").unwrap();
        let policy = Policy::default();
        let probes = collect_local_probes("rm -rf ./build", &dir, &policy);
        assert!(
            probes
                .iter()
                .any(|p| p.contains("delete target") && p.contains("directory")),
            "{:?}",
            probes
        );
        let probes2 = collect_local_probes("rm -rf ./missing-dir", &dir, &policy);
        assert!(
            probes2.iter().any(|p| p.contains("missing")),
            "{:?}",
            probes2
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

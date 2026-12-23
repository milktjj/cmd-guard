//! cmd-guard：Claude Code PreToolUse 本地命令审核器（规则层为主 + 可选小模型复核）。

pub mod audit;
pub mod cli;
pub mod decision;
pub mod lexer;
pub mod llm;
pub mod rules;

use crate::decision::{Decision, Source};
use crate::llm::{HttpReviewer, ReviewRequest, Reviewer};
use crate::rules::{Policy, RuleEvaluation, SegmentVerdict};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub decision: Decision,
    pub source: Source,
    pub rule: Option<String>,
    pub reason: String,
    pub elapsed_ms: u64,
    pub segments: Vec<SegmentVerdict>,
    pub llm_used: bool,
    pub parse_errors: Vec<String>,
}

impl Verdict {
    pub fn failsafe(reason: impl Into<String>, elapsed_ms: u64) -> Self {
        Verdict {
            decision: Decision::Ask,
            source: Source::Failsafe,
            rule: None,
            reason: reason.into(),
            elapsed_ms,
            segments: Vec::new(),
            llm_used: false,
            parse_errors: Vec::new(),
        }
    }
}

/// 三级判定：规则层 → 未决时小模型复核（可选）→ 默认策略。
///
/// 保证：
/// - 规则 deny 一票否决，模型无法翻案；
/// - 任何解析失败 / policy 错误 / 内部异常都走 fail-safe，绝不返回 allow；
/// - 只有规则层全部段 allow 时才直接 allow；模型仅在规则未决时参与。
pub fn evaluate(
    command: &str,
    cwd: &Path,
    policy: &Policy,
    reviewer: Option<&dyn Reviewer>,
    allow_llm: bool,
) -> Verdict {
    evaluate_with_owner_messages(command, cwd, policy, reviewer, allow_llm, &[])
}

/// 与 `evaluate` 相同，但把主人最近消息（来自 transcript / 显式参数）传给模型复核，
/// 用于判断命令是否是主人明确要求的操作。
pub fn evaluate_with_owner_messages(
    command: &str,
    cwd: &Path,
    policy: &Policy,
    reviewer: Option<&dyn Reviewer>,
    allow_llm: bool,
    owner_messages: &[String],
) -> Verdict {
    let start = Instant::now();
    let parsed = lexer::parse(command);

    let eval = match rules::evaluate_rules(&parsed, policy, cwd) {
        Ok(e) => e,
        Err(e) => {
            let mut v = Verdict::failsafe(
                format!("策略/规则内部错误（fail-safe）: {}", e),
                start.elapsed().as_millis() as u64,
            );
            v.decision = policy.default_decision();
            return v;
        }
    };

    let elapsed = |s: &Instant| s.elapsed().as_millis() as u64;

    // 解析失败：即使规则层部分命中 allow 也不允许放行；deny 仍然生效。
    if eval.parse_failed {
        let rule_deny = eval.decision == Some(Decision::Deny);
        let decision = if rule_deny {
            Decision::Deny
        } else {
            policy.default_decision()
        };
        let source = if rule_deny {
            Source::Rule
        } else {
            Source::Failsafe
        };
        return Verdict {
            decision,
            source,
            rule: eval.rule,
            reason: eval.reason,
            elapsed_ms: elapsed(&start),
            segments: eval.segments,
            llm_used: false,
            parse_errors: parsed.errors,
        };
    }

    if let Some(dec) = eval.decision {
        return Verdict {
            decision: dec,
            source: Source::Rule,
            rule: eval.rule,
            reason: eval.reason,
            elapsed_ms: elapsed(&start),
            segments: eval.segments,
            llm_used: false,
            parse_errors: parsed.errors,
        };
    }

    // 规则未决 → 可选小模型复核
    let want_llm = allow_llm
        && policy.defaults.llm_review
        && !policy.llm.base_url.trim().is_empty();
    if want_llm {
        let http;
        let effective: Option<&dyn Reviewer> = match reviewer {
            Some(r) => Some(r),
            None => {
                http = HttpReviewer::from_config(&policy.llm);
                Some(&http)
            }
        };
        let req = ReviewRequest {
            command: command.to_string(),
            cwd: cwd.display().to_string(),
            owner_messages: owner_messages.to_vec(),
        };
        match effective {
            Some(r) => match r.review(&req) {
                Ok(out) => {
                    return Verdict {
                        decision: out.decision,
                        source: Source::Llm,
                        rule: None,
                        reason: format!("模型复核（{}）: {}", out.decision.label_zh(), out.reason),
                        elapsed_ms: elapsed(&start),
                        segments: eval.segments,
                        llm_used: true,
                        parse_errors: parsed.errors,
                    };
                }
                Err(e) => {
                    let reason = format!(
                        "{}；模型复核失败，走默认策略（{}）: {}",
                        eval.reason,
                        policy.default_decision().label_zh(),
                        crate::audit::mask_sensitive(&e)
                    );
                    return default_verdict(&eval, policy, reason, elapsed(&start), true, &parsed);
                }
            },
            None => {
                let reason = format!(
                    "{}；模型不可用，走默认策略（{}）",
                    eval.reason,
                    policy.default_decision().label_zh()
                );
                return default_verdict(&eval, policy, reason, elapsed(&start), false, &parsed);
            }
        }
    }

    let suffix = if policy.defaults.llm_review && policy.llm.base_url.trim().is_empty() {
        "；未配置 [llm].base_url，走默认策略"
    } else {
        "；走默认策略"
    };
    let reason = format!("{}{}（{}）", eval.reason, suffix, policy.default_decision().label_zh());
    default_verdict(&eval, policy, reason, elapsed(&start), false, &parsed)
}

fn default_verdict(
    eval: &RuleEvaluation,
    policy: &Policy,
    reason: String,
    elapsed_ms: u64,
    llm_used: bool,
    parsed: &lexer::ParsedCommand,
) -> Verdict {
    Verdict {
        decision: policy.default_decision(),
        source: Source::Default,
        rule: None,
        reason,
        elapsed_ms,
        segments: eval.segments.clone(),
        llm_used,
        parse_errors: parsed.errors.clone(),
    }
}

// ---------------------------------------------------------------------------
// Hook 输入解析
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct HookEvent {
    pub tool_name: Option<String>,
    pub command: Option<String>,
    pub cwd: PathBuf,
    pub session_id: String,
    pub hook_event_name: Option<String>,
    pub permission_mode: Option<String>,
    pub tool_use_id: Option<String>,
    pub transcript_path: Option<PathBuf>,
}

/// 解析 Claude Code PreToolUse 事件 JSON；未知字段忽略。
/// 若 `tool_input.command` 存在但不是字符串，返回 Err（上层 fail-safe）。
pub fn parse_hook_event(input: &str) -> Result<HookEvent, String> {
    let v: serde_json::Value =
        serde_json::from_str(input).map_err(|e| format!("stdin 不是合法 JSON: {}", e))?;
    let obj = v
        .as_object()
        .ok_or_else(|| "hook 事件顶层不是 JSON 对象".to_string())?;
    let get_str = |key: &str| -> Option<String> {
        obj.get(key).and_then(|x| x.as_str()).map(|s| s.to_string())
    };
    let tool_input = obj.get("tool_input");
    let command = match tool_input {
        None | Some(serde_json::Value::Null) => None,
        Some(ti) => match ti.get("command") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            Some(_) => return Err("tool_input.command 不是字符串".to_string()),
        },
    };
    let cwd_str = get_str("cwd");
    let cwd = match cwd_str {
        Some(c) if !c.trim().is_empty() => PathBuf::from(c),
        _ => std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
    };
    Ok(HookEvent {
        tool_name: get_str("tool_name"),
        command,
        cwd,
        session_id: get_str("session_id").unwrap_or_default(),
        hook_event_name: get_str("hook_event_name"),
        permission_mode: get_str("permission_mode"),
        tool_use_id: get_str("tool_use_id"),
        transcript_path: get_str("transcript_path")
            .filter(|p| !p.trim().is_empty())
            .map(PathBuf::from),
    })
}


// ---------------------------------------------------------------------------
// Transcript 主人消息提取
// ---------------------------------------------------------------------------

const MAX_OWNER_MESSAGES: usize = 5;
const MAX_OWNER_MESSAGE_CHARS: usize = 500;

/// 从 Claude Code transcript（JSONL）读取最近最多 5 条真实用户消息。
/// 解析失败/文件不存在时返回空列表（不影响正常审核流程）。
pub fn read_owner_messages(path: &Path) -> Vec<String> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return Vec::new(),
    };
    let reader = std::io::BufReader::new(file);
    let mut msgs: Vec<String> = Vec::new();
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
            msgs.push(text);
            if msgs.len() > MAX_OWNER_MESSAGES {
                let drop_n = msgs.len() - MAX_OWNER_MESSAGES;
                msgs.drain(0..drop_n);
            }
        }
    }
    msgs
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

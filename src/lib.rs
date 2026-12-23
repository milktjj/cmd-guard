//! cmd-guard：Claude Code PreToolUse 本地命令审核器（Codex Guardian auto-review 风格）。
//!
//! 决策管线：
//! - 层 A 确定性预过滤：灾难性不可逆 OS 破坏硬 deny；已批准前缀（allow.*）且无复核信号时快速 allow；
//!   其余（含命中复核信号）交给 Guardian。
//! - 层 B Guardian LLM：按证据（主人消息、CLAUDE.md/AGENTS.md、只读探针）分级风险与授权。
//! - 层 C 代码层阈值：按 Outcome Policy 推导最终 decision（critical→deny；high 需授权≥medium；
//!   low/medium→allow；冲突取更严；可参考 p_deny 与 deny_threshold_basis_points）。
//! - 模型失败/超时/离线 → `[defaults].decision`（默认 allow）；只有策略损坏/事件畸形/内部异常
//!   仍 fail-safe ask。

pub mod audit;
pub mod cli;
pub mod decision;
pub mod evidence;
pub mod guardian;
pub mod lexer;
pub mod llm;
pub mod rules;

use crate::decision::{Decision, Source};
use crate::guardian::{GuardianAssessment, RiskLevel, UserAuthorization};
use crate::llm::{HttpReviewer, ReviewContext, ReviewRequest, Reviewer};
use crate::rules::{Policy, ReviewSignal, RuleEvaluation, SegmentVerdict};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

pub use crate::evidence::{read_owner_messages, read_transcript_context};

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
    /// Guardian 风险分级 / 用户授权（可选，审计向后兼容）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_level: Option<RiskLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_authorization: Option<UserAuthorization>,
    /// 命中但已交给 Guardian 分级的确定性复核信号。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<ReviewSignal>,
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
            risk_level: None,
            user_authorization: None,
            signals: Vec::new(),
        }
    }
}

/// 一次审核的补充上下文（transcript 主人/助手段落消息）。
#[derive(Debug, Clone, Default)]
pub struct EvaluateContext {
    pub owner_messages: Vec<String>,
    /// 最近助手可见文本：不可信上下文，仅供 Guardian 理解任务，不能建立授权。
    pub assistant_messages: Vec<String>,
}

impl EvaluateContext {
    pub fn from_owner_messages(msgs: &[String]) -> Self {
        EvaluateContext {
            owner_messages: msgs.to_vec(),
            assistant_messages: Vec::new(),
        }
    }

    pub fn from_transcript_path(path: Option<&Path>) -> Self {
        match path {
            Some(p) => {
                let t = read_transcript_context(p);
                EvaluateContext {
                    owner_messages: t.owner_messages,
                    assistant_messages: t.assistant_messages,
                }
            }
            None => EvaluateContext::default(),
        }
    }
}

/// 兼容接口：等价于无 transcript 上下文、无主人消息的 `evaluate_with_context`。
pub fn evaluate(
    command: &str,
    cwd: &Path,
    policy: &Policy,
    reviewer: Option<&dyn Reviewer>,
    allow_llm: bool,
) -> Verdict {
    evaluate_with_owner_messages(command, cwd, policy, reviewer, allow_llm, &[])
}

/// 兼容接口：把主人最近消息交给 Guardian 作为授权证据。
pub fn evaluate_with_owner_messages(
    command: &str,
    cwd: &Path,
    policy: &Policy,
    reviewer: Option<&dyn Reviewer>,
    allow_llm: bool,
    owner_messages: &[String],
) -> Verdict {
    let ctx = EvaluateContext::from_owner_messages(owner_messages);
    evaluate_with_context(command, cwd, policy, reviewer, allow_llm, &ctx)
}

/// 完整审核入口（hook 使用）。
pub fn evaluate_with_context(
    command: &str,
    cwd: &Path,
    policy: &Policy,
    reviewer: Option<&dyn Reviewer>,
    allow_llm: bool,
    ctx: &EvaluateContext,
) -> Verdict {
    let start = Instant::now();
    let parsed = lexer::parse(command);

    let eval = match rules::evaluate_rules(&parsed, policy, cwd) {
        Ok(e) => e,
        Err(e) => {
            // 配置/协议/规则内部异常属于 fail-safe，保持询问，不随默认策略放宽。
            return Verdict::failsafe(
                format!("策略/规则内部错误（fail-safe）: {}", e),
                start.elapsed().as_millis() as u64,
            );
        }
    };

    let elapsed = |s: &Instant| s.elapsed().as_millis() as u64;

    // 层 A 硬 deny（灾难性不可逆 OS 破坏等）直接返回，不调模型。
    if eval.decision == Some(Decision::Deny) {
        return Verdict {
            decision: Decision::Deny,
            source: Source::Rule,
            rule: eval.rule.clone(),
            reason: eval.reason.clone(),
            elapsed_ms: elapsed(&start),
            segments: eval.segments.clone(),
            llm_used: false,
            parse_errors: parsed.errors,
            risk_level: None,
            user_authorization: None,
            signals: eval.signals.clone(),
        };
    }

    // 层 A 快速 allow：已批准前缀且无复核信号，不调模型。
    if eval.decision == Some(Decision::Allow) && eval.signals.is_empty() {
        return Verdict {
            decision: Decision::Allow,
            source: Source::Rule,
            rule: eval.rule.clone(),
            reason: eval.reason.clone(),
            elapsed_ms: elapsed(&start),
            segments: eval.segments.clone(),
            llm_used: false,
            parse_errors: parsed.errors,
            risk_level: None,
            user_authorization: None,
            signals: Vec::new(),
        };
    }

    // 层 B Guardian LLM：所有未被层 A 直接决定的命令都进入 Guardian。
    // 需默认策略允许调用模型 + guardian.enabled + base_url 非空；否则走默认策略。
    let want_llm = allow_llm
        && policy.defaults.llm_review
        && policy.guardian.enabled
        && !policy.llm.base_url.trim().is_empty();
    if want_llm {
        let mut rctx = ReviewContext::from_policy(policy);
        let instruction_budget = (policy.guardian.max_prompt_chars / 3).clamp(400, 6000);
        rctx.evidence.trusted_instructions =
            evidence::collect_trusted_instructions(cwd, instruction_budget);
        rctx.evidence.owner_messages.clone_from(&ctx.owner_messages);
        rctx.evidence
            .untrusted_assistant
            .clone_from(&ctx.assistant_messages);
        rctx.evidence.signals = eval
            .signals
            .iter()
            .map(|s| (s.rule.clone(), s.reason.clone()))
            .collect();
        rctx.evidence.local_probes = evidence::collect_local_probes(command, cwd, policy);
        let req = ReviewRequest {
            command: command.to_string(),
            cwd: cwd.display().to_string(),
            owner_messages: ctx.owner_messages.clone(),
        };
        let http;
        let effective: Option<&dyn Reviewer> = match reviewer {
            Some(r) => Some(r),
            None => {
                http = HttpReviewer::from_config(&policy.llm);
                Some(&http)
            }
        };
        match effective {
            Some(r) => match r.review_guardian(&req, &rctx) {
                Ok(out) => {
                    // 层 C 阈值校验：有评估字段时在代码层重新推导最终 decision（与模型 outcome
                    // 冲突取更严，critical 永远 deny）。
                    let (decision, risk_level, user_authorization) =
                        match (out.risk_level, out.user_authorization) {
                            (Some(r), Some(a)) => {
                                let assessment = GuardianAssessment {
                                    risk_level: r,
                                    user_authorization: a,
                                    outcome: out.guardian_outcome,
                                    rationale: out.reason.clone(),
                                    p_deny: out.p_deny,
                                    prompt_injection: out.prompt_injection,
                                };
                                let d = guardian::decide(
                                    &assessment,
                                    policy.guardian.deny_threshold_basis_points,
                                );
                                (d, Some(r), Some(a))
                            }
                            _ => (out.decision, out.risk_level, out.user_authorization),
                        };
                    let mut meta = String::new();
                    if let (Some(r), Some(a)) = (risk_level, user_authorization) {
                        meta.push_str(&format!("[风险={}，授权={}] ", r.label_zh(), a.label_zh()));
                    }
                    let sig_prefix = if eval.signals.is_empty() {
                        String::new()
                    } else {
                        let rules: Vec<String> =
                            eval.signals.iter().map(|s| s.rule.clone()).collect();
                        format!("[信号 {}] ", rules.join(","))
                    };
                    let reason = format!(
                        "模型复核（{}）: {}{}{}",
                        decision.label_zh(),
                        sig_prefix,
                        meta,
                        out.reason
                    );
                    return Verdict {
                        decision,
                        source: Source::Llm,
                        rule: None,
                        reason,
                        elapsed_ms: elapsed(&start),
                        segments: eval.segments.clone(),
                        llm_used: true,
                        parse_errors: parsed.errors,
                        risk_level,
                        user_authorization,
                        signals: eval.signals.clone(),
                    };
                }
                Err(e) => {
                    let reason = format!(
                        "{}；模型复核失败，走默认策略（{}）: {}",
                        eval.reason,
                        policy.default_decision().label_zh(),
                        crate::audit::mask_sensitive(&e)
                    );
                    let source = if eval.parse_failed {
                        Source::Failsafe
                    } else {
                        Source::Default
                    };
                    return default_verdict(
                        &eval,
                        policy,
                        reason,
                        elapsed(&start),
                        true,
                        &parsed,
                        source,
                    );
                }
            },
            None => {
                let reason = format!(
                    "{}；模型不可用，走默认策略（{}）",
                    eval.reason,
                    policy.default_decision().label_zh()
                );
                let source = if eval.parse_failed {
                    Source::Failsafe
                } else {
                    Source::Default
                };
                return default_verdict(
                    &eval,
                    policy,
                    reason,
                    elapsed(&start),
                    false,
                    &parsed,
                    source,
                );
            }
        }
    }

    let suffix = if eval.parse_failed {
        "；解析失败，走默认策略"
    } else if !policy.guardian.enabled {
        "；Guardian 已关闭，走默认策略"
    } else if policy.defaults.llm_review && policy.llm.base_url.trim().is_empty() {
        "；未配置 [llm].base_url，走默认策略"
    } else {
        "；走默认策略"
    };
    let reason = format!(
        "{}{}（{}）",
        eval.reason,
        suffix,
        policy.default_decision().label_zh()
    );
    let source = if eval.parse_failed {
        Source::Failsafe
    } else {
        Source::Default
    };
    default_verdict(
        &eval,
        policy,
        reason,
        elapsed(&start),
        false,
        &parsed,
        source,
    )
}

fn default_verdict(
    eval: &RuleEvaluation,
    policy: &Policy,
    reason: String,
    elapsed_ms: u64,
    llm_used: bool,
    parsed: &lexer::ParsedCommand,
    source: Source,
) -> Verdict {
    Verdict {
        decision: policy.default_decision(),
        source,
        rule: None,
        reason,
        elapsed_ms,
        segments: eval.segments.clone(),
        llm_used,
        parse_errors: parsed.errors.clone(),
        risk_level: None,
        user_authorization: None,
        signals: eval.signals.clone(),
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

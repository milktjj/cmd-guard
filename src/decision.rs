//! 三态判定结论与输出结构。

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Deny,
    Ask,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::Deny => "deny",
            Decision::Ask => "ask",
        }
    }

    /// 人类可读中文标签；仅用于 reason 拼装与 CLI 输出，JSON 仍用 `as_str()`。
    pub fn label_zh(&self) -> &'static str {
        match self {
            Decision::Allow => "允许",
            Decision::Deny => "拒绝",
            Decision::Ask => "询问",
        }
    }
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 判定来源：规则 / 小模型 / 默认策略 / 内部 fail-safe。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Rule,
    Llm,
    Default,
    Failsafe,
}

impl Source {
    pub fn as_str(&self) -> &'static str {
        match self {
            Source::Rule => "rule",
            Source::Llm => "llm",
            Source::Default => "default",
            Source::Failsafe => "failsafe",
        }
    }

    /// 人类可读中文标签；仅用于 CLI 人类可读输出，JSON 仍用 `as_str()`。
    pub fn label_zh(&self) -> &'static str {
        match self {
            Source::Rule => "规则",
            Source::Llm => "模型复核",
            Source::Default => "默认策略",
            Source::Failsafe => "兜底",
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Claude Code PreToolUse hook 的 stdout JSON：
/// `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"...","permissionDecisionReason":"..."}}`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookSpecificOutput {
    #[serde(rename = "hookEventName")]
    pub hook_event_name: String,
    #[serde(rename = "permissionDecision")]
    pub permission_decision: Decision,
    #[serde(rename = "permissionDecisionReason")]
    pub permission_decision_reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HookOutput {
    #[serde(rename = "hookSpecificOutput")]
    pub hook_specific_output: HookSpecificOutput,
}

impl HookOutput {
    pub fn new(decision: Decision, reason: impl Into<String>) -> Self {
        HookOutput {
            hook_specific_output: HookSpecificOutput {
                hook_event_name: "PreToolUse".to_string(),
                permission_decision: decision,
                permission_decision_reason: reason.into(),
            },
        }
    }

    /// 单行 JSON（不含换行）。
    pub fn to_json_line(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| {
            "{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"ask\",\"permissionDecisionReason\":\"cmd-guard 内部序列化错误（fail-safe）\"}}".to_string()
        })
    }
}

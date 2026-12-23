//! Guardian 审核模型调用：同步阻塞 HTTP（ureq，短超时）。
//! 通过 `Reviewer` trait 可注入假实现做离线测试；不依赖外网。

use crate::decision::Decision;
use crate::guardian::{
    self, build_system_prompt, build_user_prompt, GuardianEvidence, RiskLevel, UserAuthorization,
};
use crate::rules::{GuardianConfig, LlmConfig, Policy};
use serde_json::{json, Value};
use std::io::Read;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct ReviewRequest {
    pub command: String,
    pub cwd: String,
    /// 主人最近消息（来自 transcript / 显式参数）；在 Guardian 中作为授权证据，
    /// 但不能覆盖不可信命令文本、也不能让策略失效。
    pub owner_messages: Vec<String>,
}

/// Guardian 审核上下文（证据 + 策略配置），由 `lib.rs` 在进入层 B 时组装。
#[derive(Debug, Clone)]
pub struct ReviewContext {
    pub evidence: GuardianEvidence,
    pub trusted_hosts: Vec<String>,
    pub security_policy: String,
    pub deny_threshold_basis_points: u32,
    pub max_prompt_chars: usize,
}

impl Default for ReviewContext {
    fn default() -> Self {
        let g = GuardianConfig::default();
        ReviewContext {
            evidence: GuardianEvidence::default(),
            trusted_hosts: g.trusted_hosts,
            security_policy: g.security_policy,
            deny_threshold_basis_points: g.deny_threshold_basis_points,
            max_prompt_chars: g.max_prompt_chars,
        }
    }
}

impl ReviewContext {
    pub fn from_policy(policy: &Policy) -> Self {
        let g = &policy.guardian;
        ReviewContext {
            evidence: GuardianEvidence::default(),
            trusted_hosts: g.trusted_hosts.clone(),
            security_policy: g.security_policy.clone(),
            deny_threshold_basis_points: g.deny_threshold_basis_points,
            max_prompt_chars: g.max_prompt_chars,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReviewOutput {
    /// 最终判定（已按 Guardian Outcome Policy 代码层阈值推导）。
    pub decision: Decision,
    /// 中文理由（Guardian rationale 或模型理由）。
    pub reason: String,
    pub risk_level: Option<RiskLevel>,
    pub user_authorization: Option<UserAuthorization>,
    /// 模型显式给出的 outcome（可能被代码层阈值覆盖）。
    pub guardian_outcome: Option<Decision>,
    pub p_deny: Option<f64>,
    pub prompt_injection: bool,
}

impl ReviewOutput {
    pub fn new(decision: Decision, reason: impl Into<String>) -> Self {
        ReviewOutput {
            decision,
            reason: reason.into(),
            risk_level: None,
            user_authorization: None,
            guardian_outcome: None,
            p_deny: None,
            prompt_injection: false,
        }
    }

    pub fn from_assessment(assessment: &guardian::GuardianAssessment, decision: Decision) -> Self {
        ReviewOutput {
            decision,
            reason: assessment.rationale.clone(),
            risk_level: Some(assessment.risk_level),
            user_authorization: Some(assessment.user_authorization),
            guardian_outcome: assessment.outcome,
            p_deny: assessment.p_deny,
            prompt_injection: assessment.prompt_injection,
        }
    }
}

pub trait Reviewer {
    fn review(&self, req: &ReviewRequest) -> Result<ReviewOutput, String>;

    /// Guardian 审核入口。默认退化为 `review`（兼容只实现旧接口的假 Reviewer）；
    /// `HttpReviewer` 覆写为完整 Guardian prompt + JSON 解析 + 阈值判定。
    fn review_guardian(
        &self,
        req: &ReviewRequest,
        _ctx: &ReviewContext,
    ) -> Result<ReviewOutput, String> {
        self.review(req)
    }
}

pub struct HttpReviewer {
    cfg: LlmConfig,
    api_key: Option<String>,
}

impl HttpReviewer {
    /// 从环境变量（名字由 cfg.api_key_env 指定）读取密钥；不写日志、不硬编码。
    pub fn from_config(cfg: &LlmConfig) -> Self {
        let api_key = if cfg.api_key_env.trim().is_empty() {
            None
        } else {
            std::env::var(&cfg.api_key_env)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        HttpReviewer {
            cfg: cfg.clone(),
            api_key,
        }
    }

    fn endpoint(&self) -> String {
        let base = self.cfg.base_url.trim().trim_end_matches('/');
        let style = self.cfg.api_style.trim().to_ascii_lowercase();
        if style == "anthropic" {
            if base.ends_with("/messages") {
                base.to_string()
            } else if base.ends_with("/v1") {
                format!("{}/messages", base)
            } else {
                format!("{}/v1/messages", base)
            }
        } else if base.ends_with("/chat/completions") {
            base.to_string()
        } else if base.ends_with("/v1") {
            format!("{}/chat/completions", base)
        } else {
            format!("{}/v1/chat/completions", base)
        }
    }

    fn request_guardian(&self, req: &ReviewRequest, ctx: &ReviewContext) -> Result<String, String> {
        if self.cfg.base_url.trim().is_empty() {
            return Err("未配置 [llm].base_url".to_string());
        }
        let style = self.cfg.api_style.trim().to_ascii_lowercase();
        let system = build_system_prompt(&ctx.security_policy, &ctx.trusted_hosts);
        let mut evidence = ctx.evidence.clone();
        if evidence.owner_messages.is_empty() && !req.owner_messages.is_empty() {
            evidence.owner_messages.clone_from(&req.owner_messages);
        }
        let user = build_user_prompt(
            &req.command,
            &req.cwd,
            &ctx.trusted_hosts,
            &evidence,
            ctx.max_prompt_chars,
        );
        let max_tokens = self.cfg.max_tokens.max(16);
        let effort = self.cfg.effort.trim();
        let body = if style == "anthropic" {
            let mut b = json!({
                "model": self.cfg.model,
                "max_tokens": max_tokens,
                "system": system,
                "messages": [{"role": "user", "content": user}]
            });
            if !effort.is_empty() {
                if let Some(obj) = b.as_object_mut() {
                    obj.insert("output_config".to_string(), json!({"effort": effort}));
                }
            }
            if self.cfg.disable_thinking {
                if let Some(obj) = b.as_object_mut() {
                    obj.insert("thinking".to_string(), json!({"type": "disabled"}));
                }
            }
            b
        } else {
            json!({
                "model": self.cfg.model,
                "temperature": 0,
                "max_tokens": max_tokens,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user}
                ]
            })
        };
        let payload = serde_json::to_string(&body).map_err(|e| format!("构造请求失败: {}", e))?;
        let url = self.endpoint();
        let timeout_ms = self.cfg.timeout_ms.clamp(100, 120_000);
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_millis(timeout_ms))
            .build();
        let mut request = agent.post(&url).set("Content-Type", "application/json");
        if style == "anthropic" {
            request = request.set("anthropic-version", "2023-06-01");
            if !effort.is_empty() {
                request = request.set("anthropic-beta", "effort-2025-11-24");
            }
            if let Some(key) = &self.api_key {
                request = request.set("x-api-key", key);
            }
        } else if let Some(key) = &self.api_key {
            request = request.set("Authorization", &format!("Bearer {}", key));
        }
        let resp = match request.send_string(&payload) {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _r)) => {
                return Err(format!("LLM HTTP 状态码 {}", code));
            }
            Err(e) => {
                // 不回显可能带密钥的细节；ureq 的 Transport 错误不含 header
                return Err(format!("LLM 请求失败: {}", e));
            }
        };
        let mut text = String::new();
        resp.into_reader()
            .take(256 * 1024)
            .read_to_string(&mut text)
            .map_err(|e| format!("读取 LLM 响应失败: {}", e))?;
        let value: Value =
            serde_json::from_str(&text).map_err(|e| format!("LLM 响应不是合法 JSON: {}", e))?;
        let content = if style == "anthropic" {
            value
                .get("content")
                .and_then(|c| c.as_array())
                .and_then(|arr| {
                    arr.iter()
                        .find(|b| b.get("type").and_then(|t| t.as_str()) == Some("text"))
                        .and_then(|b| b.get("text"))
                        .and_then(|t| t.as_str())
                })
                .unwrap_or("")
                .to_string()
        } else {
            value
                .pointer("/choices/0/message/content")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        Ok(content)
    }
}

impl Reviewer for HttpReviewer {
    fn review(&self, req: &ReviewRequest) -> Result<ReviewOutput, String> {
        let mut ctx = ReviewContext::default();
        ctx.evidence.owner_messages.clone_from(&req.owner_messages);
        self.review_guardian(req, &ctx)
    }

    fn review_guardian(
        &self,
        req: &ReviewRequest,
        ctx: &ReviewContext,
    ) -> Result<ReviewOutput, String> {
        let content = self.request_guardian(req, ctx)?;
        let assessment = guardian::parse_guardian_response(&content)?;
        let decision = guardian::decide(&assessment, ctx.deny_threshold_basis_points);
        Ok(ReviewOutput::from_assessment(&assessment, decision))
    }
}

/// 兼容旧版 `{decision, reason}` 输出解析（仅供旧配置/测试与迁移参考，Guardian 路径使用
/// `guardian::parse_guardian_response`）。
pub fn parse_model_decision(content: &str) -> Result<ReviewOutput, String> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err("LLM 返回空内容".to_string());
    }
    let start = trimmed.find('{');
    let end = trimmed.rfind('}');
    let json_str = match (start, end) {
        (Some(s), Some(e)) if e >= s => &trimmed[s..=e],
        _ => return Err("LLM 输出中没有 JSON 对象".to_string()),
    };
    let v: Value =
        serde_json::from_str(json_str).map_err(|e| format!("LLM 输出 JSON 解析失败: {}", e))?;
    let dec_str = v
        .get("decision")
        .and_then(|d| d.as_str())
        .ok_or_else(|| "LLM 输出缺少 decision 字段".to_string())?;
    let decision = match dec_str.trim().to_ascii_lowercase().as_str() {
        "allow" => Decision::Allow,
        "ask" => Decision::Ask,
        "deny" => Decision::Deny,
        other => return Err(format!("LLM 返回了非法 decision: {}", other)),
    };
    let reason = v
        .get("reason")
        .and_then(|r| r.as_str())
        .map(|s| truncate_chars(s.trim(), 300))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "模型未提供理由".to_string());
    Ok(ReviewOutput::new(decision, reason))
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

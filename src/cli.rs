//! 命令行子命令：hook（默认）、test、lint、stats、last。

use crate::audit::{self, AuditEntry};
use crate::decision::{Decision, HookOutput, Source};
use crate::rules::{self, Policy};
use crate::{evaluate_with_context, parse_hook_event, EvaluateContext};
use serde_json::Value;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn run(raw_args: Vec<String>) -> i32 {
    let mut policy_arg: Option<PathBuf> = None;
    let mut args: Vec<String> = Vec::new();
    let mut it = raw_args.into_iter();
    while let Some(a) = it.next() {
        if a == "--policy" {
            if let Some(p) = it.next() {
                policy_arg = Some(PathBuf::from(p));
            } else {
                eprintln!("--policy 需要一个路径参数");
                return 2;
            }
        } else if let Some(p) = a.strip_prefix("--policy=") {
            policy_arg = Some(PathBuf::from(p));
        } else {
            args.push(a);
        }
    }

    let cmd = args.first().map(|s| s.as_str()).unwrap_or("hook");
    match cmd {
        "hook" | "run" => run_hook(policy_arg.as_deref()),
        "test" => run_test(&args[1..], policy_arg.as_deref()),
        "lint" => run_lint(&args[1..], policy_arg.as_deref()),
        "stats" => run_stats(&args[1..], policy_arg.as_deref()),
        "last" => run_last(&args[1..], policy_arg.as_deref()),
        "help" | "--help" | "-h" => {
            print_help();
            0
        }
        "version" | "--version" | "-V" => {
            println!("cmd-guard {}", VERSION);
            0
        }
        // 无参数时 main 已按 hook 处理；未知子命令
        other => {
            eprintln!("未知子命令: {}", other);
            eprintln!("运行 `cmd-guard help` 查看用法");
            2
        }
    }
}

fn print_help() {
    println!(
        "cmd-guard {} — Claude Code PreToolUse 本地命令审核器",
        VERSION
    );
    println!();
    println!("用法:");
    println!("  cmd-guard [hook]                 从 stdin 读 PreToolUse JSON，stdout 输出单行 hookSpecificOutput JSON");
    println!("  cmd-guard test <命令> [--cwd P] [--json] [--llm] [--transcript P] [--owner-message TEXT]");
    println!(
        "                                   离线测试命令判定（默认不调用模型；--llm 才走模型复核；"
    );
    println!(
        "                                   --transcript/--owner-message 提供主人最近消息上下文）"
    );
    println!(
        "  cmd-guard lint [--json]          检查 policy.toml（allow/deny 冲突、正则合法性等）"
    );
    println!("  cmd-guard stats [--days N] [--dir D] [--json]");
    println!("  cmd-guard last [N] [--dir D] [--json]");
    println!("  cmd-guard help | version");
    println!();
    println!("全局选项:");
    println!("  --policy <path>  指定 policy.toml（也可用环境变量 CMD_GUARD_POLICY）");
    println!();
    println!("policy 查找顺序: --policy > CMD_GUARD_POLICY > ~/.config/cmd-guard/policy.toml");
    println!("                 > 可执行文件同目录/policy.toml > 当前目录/policy.toml > 内置默认");
    println!("无子命令时等价于 `cmd-guard hook`（从 stdin 读取 hook 事件）。");
}

// ---------------------------------------------------------------------------
// hook
// ---------------------------------------------------------------------------

fn run_hook(policy_arg: Option<&Path>) -> i32 {
    // 1) 读取 stdin
    let mut input = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut input) {
        emit_failsafe(
            &Policy::default(),
            "stdin 读取失败",
            &format!("读取 stdin 失败: {}", e),
            0,
        );
        return 0;
    }

    // 2) 加载 policy（失败 → fail-safe，不允许放行）
    let (policy, _policy_path) = match rules::load_policy(policy_arg) {
        Ok(v) => v,
        Err(e) => {
            let default_policy = Policy::default();
            // policy 加载失败属于配置 fail-safe：始终询问，不随默认策略放宽。
            let decision = Decision::Ask;
            let reason = format!(
                "{}：policy 加载失败（fail-safe）: {}",
                decision.label_zh(),
                e
            );
            let mut entry =
                AuditEntry::new("", "", "", "", decision, Source::Failsafe, None, &reason, 0);
            let _ = audit::append_entry(&default_policy, &entry);
            entry.ts = String::new();
            let out = HookOutput::new(decision, reason);
            println!("{}", out.to_json_line());
            return 0;
        }
    };

    // 3) 解析事件
    let event = match parse_hook_event(&input) {
        Ok(ev) => ev,
        Err(e) => {
            emit_failsafe(
                &policy,
                "hook",
                &format!("事件解析失败（fail-safe）: {}", e),
                0,
            );
            return 0;
        }
    };
    let tool_name = event.tool_name.clone().unwrap_or_default();

    // 4) 只接 Bash：非 Bash 时输出空 stdout，让正常权限流程接管。
    match event.tool_name.as_deref() {
        Some("Bash") => {}
        Some(name) if !name.is_empty() => {
            if policy.defaults.bash_only || event.command.is_none() {
                return 0;
            }
            // bash_only=false 时仍按事件里的 command 处理（显式选择放开）
        }
        _ => {
            // tool_name 缺失/为空：畸形事件，fail-safe 为默认结论（ask 或 deny）
            emit_failsafe(
                &policy,
                &tool_name,
                "hook 事件缺少 tool_name（fail-safe）",
                0,
            );
            return 0;
        }
    }

    let Some(command) = event.command.as_deref() else {
        emit_failsafe(
            &policy,
            &tool_name,
            "hook 事件缺少 tool_input.command（fail-safe）",
            0,
        );
        return 0;
    };

    // 5) 判定（若事件带 transcript_path，读取主人最近消息与助手上下文作为 Guardian 证据）
    let ctx = EvaluateContext::from_transcript_path(event.transcript_path.as_deref());
    let verdict = evaluate_with_context(command, &event.cwd, &policy, None, true, &ctx);

    // 6) 审计（写失败只 stderr）
    let entry = AuditEntry::new(
        event.cwd.display().to_string(),
        event.session_id.clone(),
        if tool_name.is_empty() {
            "Bash".to_string()
        } else {
            tool_name.clone()
        },
        command,
        verdict.decision,
        verdict.source,
        verdict.rule.clone(),
        &verdict.reason,
        verdict.elapsed_ms,
    )
    .with_guardian_assessment(verdict.risk_level, verdict.user_authorization);
    if let Err(e) = audit::append_entry(&policy, &entry) {
        eprintln!("cmd-guard: 审计写入失败（不影响判定）: {}", e);
    }

    // 7) stdout 仅一行 JSON（理由前缀用中文结论，rule id 保留英文标识符）
    let label = verdict.decision.label_zh();
    let reason = match &verdict.rule {
        Some(r) => format!("[{}] {}：{}", r, label, verdict.reason),
        None => format!("{}：{}", label, verdict.reason),
    };
    let out = HookOutput::new(verdict.decision, reason);
    println!("{}", out.to_json_line());
    0
}

fn emit_failsafe(policy: &Policy, tool_name: &str, reason: &str, elapsed_ms: u64) {
    // 畸形事件/协议错误：固定 ask，防止事件损坏被默认 allow 放过。
    let decision = Decision::Ask;
    let reason = format!("{}：{}", decision.label_zh(), reason);
    let entry = AuditEntry::new(
        "",
        "",
        tool_name,
        "",
        decision,
        Source::Failsafe,
        None,
        &reason,
        elapsed_ms,
    );
    if let Err(e) = audit::append_entry(policy, &entry) {
        eprintln!("cmd-guard: 审计写入失败（不影响判定）: {}", e);
    }
    let out = HookOutput::new(decision, reason);
    println!("{}", out.to_json_line());
}

// ---------------------------------------------------------------------------
// test
// ---------------------------------------------------------------------------

fn run_test(args: &[String], policy_arg: Option<&Path>) -> i32 {
    let mut cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut json = false;
    let mut use_llm = false;
    let mut transcript: Option<PathBuf> = None;
    let mut owner_messages: Vec<String> = Vec::new();
    let mut cmd_parts: Vec<String> = Vec::new();
    let mut i = 0;
    let mut literal = false;
    while i < args.len() {
        let a = &args[i];
        if !literal && a == "--" {
            literal = true;
        } else if !literal && a == "--cwd" {
            if i + 1 >= args.len() {
                eprintln!("--cwd 需要路径");
                return 2;
            }
            cwd = PathBuf::from(&args[i + 1]);
            i += 1;
        } else if !literal && a == "--json" {
            json = true;
        } else if !literal && a == "--llm" {
            use_llm = true;
        } else if !literal && a == "--transcript" {
            if i + 1 >= args.len() {
                eprintln!("--transcript 需要路径");
                return 2;
            }
            transcript = Some(PathBuf::from(&args[i + 1]));
            i += 1;
        } else if !literal && a == "--owner-message" {
            if i + 1 >= args.len() {
                eprintln!("--owner-message 需要文本");
                return 2;
            }
            owner_messages.push(args[i + 1].clone());
            i += 1;
        } else if !literal && (a == "--help" || a == "-h") {
            println!("用法: cmd-guard test '<命令>' [--cwd path] [--json] [--llm] [--transcript path] [--owner-message text]");
            return 0;
        } else {
            cmd_parts.push(a.clone());
        }
        i += 1;
    }
    if cmd_parts.is_empty() {
        eprintln!("用法: cmd-guard test '<命令>' [--cwd path] [--json] [--llm] [--transcript path] [--owner-message text]");
        return 2;
    }
    let command = cmd_parts.join(" ");

    let (policy, _) = match rules::load_policy(policy_arg) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };

    let mut ctx = EvaluateContext::from_transcript_path(transcript.as_deref());
    ctx.owner_messages.extend(owner_messages);
    let verdict = evaluate_with_context(&command, &cwd, &policy, None, use_llm, &ctx);
    if json {
        match serde_json::to_string_pretty(&verdict) {
            Ok(s) => println!("{}", s),
            Err(e) => {
                eprintln!("序列化失败: {}", e);
                return 1;
            }
        }
    } else {
        println!("命令: {}", command);
        println!("工作目录: {}", cwd.display());
        println!("判定: {}", verdict.decision.label_zh());
        println!("来源: {}", verdict.source.label_zh());
        println!("规则: {}", verdict.rule.as_deref().unwrap_or("-"));
        println!("理由: {}", verdict.reason);
        println!("调用模型: {}", if verdict.llm_used { "是" } else { "否" });
        println!("耗时: {}ms", verdict.elapsed_ms);
        if let Some(r) = verdict.risk_level {
            println!("风险等级: {}（{}）", r.as_str(), r.label_zh());
        }
        if let Some(a) = verdict.user_authorization {
            println!("用户授权: {}（{}）", a.as_str(), a.label_zh());
        }
        if !verdict.signals.is_empty() {
            println!("复核信号:");
            for s in &verdict.signals {
                println!("  [{}] {}", s.rule, s.reason);
            }
        }
        if !verdict.segments.is_empty() {
            println!("分段:");
            for s in &verdict.segments {
                let d = s
                    .decision
                    .map(|d| d.label_zh().to_string())
                    .unwrap_or_else(|| "未决".to_string());
                println!(
                    "  [{}] {}{} 规则={} `{}`",
                    s.index,
                    d,
                    if s.nested { "（嵌套）" } else { "" },
                    s.rule.as_deref().unwrap_or("-"),
                    s.raw
                );
            }
        }
    }
    0
}

// ---------------------------------------------------------------------------
// lint
// ---------------------------------------------------------------------------

fn run_lint(args: &[String], policy_arg: Option<&Path>) -> i32 {
    let mut json = false;
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            "--help" | "-h" => {
                println!("用法: cmd-guard lint [--json]");
                return 0;
            }
            other => {
                eprintln!("未知参数: {}", other);
                return 2;
            }
        }
    }
    let (policy, path) = match rules::load_policy(policy_arg) {
        Ok(v) => v,
        Err(e) => {
            if json {
                let report = rules::LintReport {
                    policy_path: policy_arg.map(|p| p.display().to_string()),
                    errors: vec![e],
                    warnings: vec![],
                };
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).unwrap_or_default()
                );
            } else {
                eprintln!("lint 失败: {}", e);
            }
            return 1;
        }
    };
    let report = rules::lint_policy(&policy, path.as_deref());
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        match &report.policy_path {
            Some(p) => println!("策略文件: {}", p),
            None => println!("策略文件: (未找到 policy.toml，使用内置默认策略)"),
        }
        for w in &report.warnings {
            println!("警告: {}", w);
        }
        for e in &report.errors {
            println!("错误: {}", e);
        }
        if report.ok() {
            println!(
                "通过：{} 个错误，{} 个警告",
                report.errors.len(),
                report.warnings.len()
            );
        } else {
            println!(
                "失败：{} 个错误，{} 个警告",
                report.errors.len(),
                report.warnings.len()
            );
        }
    }
    if report.ok() {
        0
    } else {
        1
    }
}

// ---------------------------------------------------------------------------
// stats / last
// ---------------------------------------------------------------------------

fn resolve_dir_for_read(
    args: &[String],
    policy_arg: Option<&Path>,
) -> (PathBuf, Option<String>, Option<u64>, bool) {
    let mut dir: Option<PathBuf> = None;
    let mut days: Option<u64> = None;
    let mut json = false;
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--dir" {
            if i + 1 < args.len() {
                dir = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
        } else if let Some(d) = a.strip_prefix("--dir=") {
            dir = Some(PathBuf::from(d));
        } else if a == "--days" {
            if i + 1 < args.len() {
                days = args[i + 1].parse::<u64>().ok();
                i += 1;
            }
        } else if let Some(d) = a.strip_prefix("--days=") {
            days = d.parse::<u64>().ok();
        } else if a == "--json" {
            json = true;
        } else if a == "--help" || a == "-h" {
            positional.push("--help".to_string());
        } else {
            positional.push(a.clone());
        }
        i += 1;
    }
    let dir = match dir {
        Some(d) => d,
        None => match rules::load_policy(policy_arg) {
            Ok((policy, _)) => audit::resolve_audit_dir(&policy),
            Err(_) => audit::resolve_audit_dir(&Policy::default()),
        },
    };
    (dir, positional.first().cloned(), days, json)
}

fn entry_str(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn run_stats(args: &[String], policy_arg: Option<&Path>) -> i32 {
    let (dir, pos, days, json) = resolve_dir_for_read(args, policy_arg);
    if pos.as_deref() == Some("--help") {
        println!("用法: cmd-guard stats [--days N] [--dir D] [--json]");
        return 0;
    }
    let mut entries = audit::read_entries(&dir);
    if let Some(d) = days {
        let (secs, _) = audit::now_unix();
        let cutoff_secs = secs.saturating_sub(d.saturating_mul(86_400));
        let (y, m, dd) = audit::utc_ymd(cutoff_secs);
        let cutoff = format!("{:04}-{:02}-{:02}", y, m, dd);
        entries.retain(|v| {
            let ts = entry_str(v, "ts");
            ts.len() >= 10 && &ts[..10] >= cutoff.as_str()
        });
    }
    let mut by_decision: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_source: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_rule: BTreeMap<String, u64> = BTreeMap::new();
    let today = audit::today_utc_date();
    let mut today_count = 0u64;
    for e in &entries {
        let dec = entry_str(e, "decision");
        *by_decision.entry(dec).or_insert(0) += 1;
        let src = entry_str(e, "source");
        *by_source.entry(src).or_insert(0) += 1;
        let rule = entry_str(e, "rule");
        if !rule.is_empty() {
            *by_rule.entry(rule).or_insert(0) += 1;
        }
        let ts = entry_str(e, "ts");
        if ts.len() >= 10 && ts[..10] == today {
            today_count += 1;
        }
    }
    if json {
        let out = serde_json::json!({
            "dir": dir.display().to_string(),
            "days": days,
            "total": entries.len(),
            "today": today_count,
            "by_decision": by_decision,
            "by_source": by_source,
            "by_rule": by_rule,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!("审计目录: {}", dir.display());
        println!("总数: {}（今天: {}）", entries.len(), today_count);
        println!("按判定:");
        for (k, v) in &by_decision {
            println!("  {}: {}", zh_decision_label(k), v);
        }
        println!("按来源:");
        for (k, v) in &by_source {
            println!("  {}: {}", zh_source_label(k), v);
        }
        if !by_rule.is_empty() {
            let mut rules: Vec<(&String, &u64)> = by_rule.iter().collect();
            rules.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            println!("命中规则排行:");
            for (k, v) in rules.into_iter().take(10) {
                println!("  {:<32} {}", k, v);
            }
        }
    }
    0
}

fn run_last(args: &[String], policy_arg: Option<&Path>) -> i32 {
    let (dir, pos, _days, json) = resolve_dir_for_read(args, policy_arg);
    if pos.as_deref() == Some("--help") {
        println!("用法: cmd-guard last [N] [--dir D] [--json]");
        return 0;
    }
    let n: usize = pos
        .as_deref()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(10);
    let entries = audit::read_entries(&dir);
    let start = entries.len().saturating_sub(n);
    let slice = &entries[start..];
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(slice).unwrap_or_default()
        );
    } else {
        if slice.is_empty() {
            println!("(无审计记录，目录: {})", dir.display());
        } else {
            println!(
                "{:<24} {:<4} {:<8} {:<26} 命令",
                "时间", "判定", "来源", "规则"
            );
        }
        for e in slice {
            let ts = entry_str(e, "ts");
            let decision = entry_str(e, "decision");
            let source = entry_str(e, "source");
            let rule = entry_str(e, "rule");
            let cmd = entry_str(e, "command");
            let reason = entry_str(e, "reason");
            println!(
                "{:<24} {:<4} {:<8} {:<26} {}",
                ts,
                zh_decision_label(&decision),
                zh_source_label(&source),
                if rule.is_empty() { "-" } else { &rule },
                truncate_display(&cmd, 100)
            );
            if !reason.is_empty() {
                println!("   理由: {}", truncate_display(&reason, 160));
            }
        }
    }
    0
}

fn truncate_display(s: &str, max: usize) -> String {
    let one_line: String = s.chars().map(|c| if c == '\n' { ' ' } else { c }).collect();
    if one_line.chars().count() <= max {
        one_line
    } else {
        let mut out: String = one_line.chars().take(max).collect();
        out.push('…');
        out
    }
}

fn zh_decision_label(raw: &str) -> String {
    match raw {
        "allow" => Decision::Allow.label_zh().to_string(),
        "ask" => Decision::Ask.label_zh().to_string(),
        "deny" => Decision::Deny.label_zh().to_string(),
        other => other.to_string(),
    }
}

fn zh_source_label(raw: &str) -> String {
    match raw {
        "rule" => Source::Rule.label_zh().to_string(),
        "llm" => Source::Llm.label_zh().to_string(),
        "default" => Source::Default.label_zh().to_string(),
        "failsafe" => Source::Failsafe.label_zh().to_string(),
        other => other.to_string(),
    }
}

mod common;
use cmd_guard::decision::{Decision, Source};
use cmd_guard::evaluate;
use cmd_guard::rules::{lint_policy, load_policy, resolve_policy_path, Policy};
use common::{temp_dir, write_file, OFFLINE_POLICY};
use std::path::Path;

fn eval_with(cmd: &str, policy: &Policy) -> cmd_guard::Verdict {
    evaluate(cmd, Path::new("/tmp"), policy, None, false)
}

#[test]
fn parse_defaults_and_sections() {
    let toml = r#"
[defaults]
decision = "deny"
llm_review = false
bash_only = false

[deny]
patterns = [
  { id = "custom.no_npm_publish", pattern = "\\bnpm\\s+publish\\b", reason = "禁止发布" },
]
disabled = ["deny.mkfs"]

[allow]
patterns = [
  { id = "custom.allow_make_test", pattern = "^make\\s+test$", reason = "允许测试" },
]

[llm]
base_url = "http://127.0.0.1:15721/v1"
model = "small"
api_key_env = "MY_KEY_ENV"
timeout_ms = 1234
api_style = "anthropic"
max_tokens = 99
effort = "low"
disable_thinking = true

[audit]
dir = "/tmp/audit-x"
enabled = false

[unknown_section]
foo = "bar"
"#;
    let p = Policy::from_toml_str(toml).expect("parse");
    assert_eq!(p.defaults.decision, Decision::Deny);
    assert!(!p.defaults.llm_review);
    assert!(!p.defaults.bash_only);
    assert_eq!(p.deny.patterns.len(), 1);
    assert_eq!(p.deny.patterns[0].id, "custom.no_npm_publish");
    assert_eq!(p.deny.disabled, vec!["deny.mkfs"]);
    assert_eq!(p.allow.patterns[0].pattern, "^make\\s+test$");
    assert_eq!(p.llm.base_url, "http://127.0.0.1:15721/v1");
    assert_eq!(p.llm.model, "small");
    assert_eq!(p.llm.api_key_env, "MY_KEY_ENV");
    assert_eq!(p.llm.timeout_ms, 1234);
    assert_eq!(p.llm.api_style, "anthropic");
    assert_eq!(p.llm.max_tokens, 99);
    assert_eq!(p.llm.effort, "low");
    assert!(p.llm.disable_thinking);
    assert_eq!(p.audit.dir, "/tmp/audit-x");
    assert!(!p.audit.enabled);

    // 旧 policy 无 effort / disable_thinking 字段时使用默认值
    let old = Policy::from_toml_str("[llm]\nbase_url = \"http://127.0.0.1:1/v1\"\n").unwrap();
    assert_eq!(old.llm.effort, "");
    assert!(!old.llm.disable_thinking);
}

#[test]
fn invalid_toml_and_invalid_decision_are_errors() {
    assert!(Policy::from_toml_str("not = [toml").is_err());
    let bad_decision = "[defaults]\ndecision = \"maybe\"\n";
    assert!(Policy::from_toml_str(bad_decision).is_err());
}

#[test]
fn default_decision_allow_is_valid() {
    let p =
        Policy::from_toml_str("[defaults]\ndecision = \"allow\"\nllm_review = false\n").unwrap();
    assert_eq!(p.defaults.decision, Decision::Allow);
    assert_eq!(p.default_decision(), Decision::Allow);
    let v = eval_with("mystery-bin --flag", &p);
    assert_eq!(v.decision, Decision::Allow);
    assert_eq!(v.source, Source::Default);
    let report = lint_policy(&p, None);
    assert!(
        report.errors.is_empty(),
        "lint should accept defaults.decision = allow: {:?}",
        report.errors
    );
}

#[test]
fn default_decision_deny_applies_when_undecided_and_on_parse_error() {
    let p = Policy::from_toml_str("[defaults]\ndecision = \"deny\"\nllm_review = false\n").unwrap();
    let v = eval_with("mystery-bin --flag", &p);
    assert_eq!(v.decision, Decision::Deny);
    assert_eq!(v.source, Source::Default);

    let v = eval_with("ls \"unclosed", &p);
    assert_eq!(v.decision, Decision::Deny);
    assert_eq!(v.source, Source::Failsafe);

    // 规则 allow 仍然优先于默认 deny（规则层已判定）
    let v = eval_with("ls -la", &p);
    assert_eq!(v.decision, Decision::Allow);
    assert_eq!(v.source, Source::Rule);
}

#[test]
fn missing_sections_use_defaults() {
    let p = Policy::from_toml_str("").unwrap();
    assert_eq!(p.defaults.decision, Decision::Allow);
    assert!(p.defaults.llm_review);
    assert!(p.defaults.bash_only);
    assert_eq!(p.default_decision(), Decision::Allow);
}

#[test]
fn custom_deny_and_allow_patterns_work() {
    let toml = r#"
[defaults]
llm_review = false

[deny]
patterns = [
  { id = "custom.no_npm_publish", pattern = "\\bnpm\\s+publish\\b", reason = "禁止发布" },
]

[allow]
patterns = [
  { id = "custom.allow_make_test", pattern = "^make\\s+test$", reason = "允许测试" },
]
"#;
    let p = Policy::from_toml_str(toml).unwrap();

    let v = eval_with("npm publish --access public", &p);
    assert_eq!(v.decision, Decision::Deny);
    assert_eq!(v.rule.as_deref(), Some("custom.no_npm_publish"));

    // 自定义 deny 也可命中组合命令中的某一段
    let v = eval_with("ls && npm publish", &p);
    assert_eq!(v.decision, Decision::Deny);
    assert_eq!(v.rule.as_deref(), Some("custom.no_npm_publish"));

    let v = eval_with("make test", &p);
    assert_eq!(v.decision, Decision::Allow);
    assert_eq!(v.rule.as_deref(), Some("custom.allow_make_test"));

    // 自定义 allow 不能覆盖内置（或自定义）deny
    let v = eval_with("echo hi && make test", &p);
    assert_eq!(v.decision, Decision::Allow);
    let toml2 = r#"
[defaults]
llm_review = false
[allow]
patterns = [{ id = "custom.allow_rm", pattern = "^rm\\s+-rf\\s+/$", reason = "放行" }]
"#;
    let p2 = Policy::from_toml_str(toml2).unwrap();
    let v = eval_with("rm -rf /", &p2);
    assert_eq!(
        v.decision,
        Decision::Deny,
        "deny 必须一票否决，不能被 allow pattern 放行"
    );
    assert_eq!(v.rule.as_deref(), Some("deny.rm_rf_root"));
}

#[test]
fn disabled_builtin_rule() {
    let p = Policy::from_toml_str(
        "[defaults]\nllm_review = false\n[deny]\ndisabled = [\"deny.rm_rf_root\"]\n",
    )
    .unwrap();
    let v = eval_with("rm -rf /", &p);
    // 禁用 deny 规则后不再 deny，走默认策略 allow
    assert_ne!(v.decision, Decision::Deny, "{:?}", v);
    assert_eq!(v.decision, Decision::Allow);
    assert_eq!(v.source, Source::Default);

    let p2 = Policy::from_toml_str(
        "[defaults]\nllm_review = false\n[allow]\ndisabled = [\"allow.readonly\"]\n",
    )
    .unwrap();
    let v = eval_with("ls", &p2);
    assert_eq!(v.decision, Decision::Allow);
    assert_eq!(v.source, Source::Default);
}

#[test]
fn invalid_custom_regex_fails_safe() {
    let p = Policy::from_toml_str(
        "[defaults]\nllm_review = false\n[deny]\npatterns = [{ id = \"bad\", pattern = \"([\", reason = \"x\" }]\n",
    )
    .unwrap();
    // 即使命令本身是只读 allow，也不能因规则错误而放行
    let v = eval_with("ls", &p);
    assert_eq!(v.decision, Decision::Ask);
    assert_eq!(v.source, Source::Failsafe);
    assert!(
        v.reason.contains("fail-safe")
            || v.reason.contains("fail_safe")
            || v.reason.contains("正则"),
        "{}",
        v.reason
    );
}

#[test]
fn lint_clean_policy_has_no_errors() {
    let p = Policy::from_toml_str(OFFLINE_POLICY).unwrap();
    let r = lint_policy(&p, None);
    assert!(r.errors.is_empty(), "errors: {:?}", r.errors);
    let repo_policy = Policy::from_toml_str(include_str!("../policy.toml")).unwrap();
    let r2 = lint_policy(&repo_policy, None);
    assert!(
        r2.errors.is_empty(),
        "repo policy.toml errors: {:?}",
        r2.errors
    );
}

#[test]
fn lint_detects_allow_deny_conflicts() {
    // 同 id
    let p = Policy::from_toml_str(
        r#"
[deny]
patterns = [{ id = "dup.id", pattern = "foo", reason = "x" }]
[allow]
patterns = [{ id = "dup.id", pattern = "bar", reason = "y" }]
"#,
    )
    .unwrap();
    let r = lint_policy(&p, None);
    assert!(
        r.errors.iter().any(|e| e.contains("id 冲突")),
        "{:?}",
        r.errors
    );

    // 同 pattern
    let p = Policy::from_toml_str(
        r#"
[deny]
patterns = [{ id = "d1", pattern = "^foo$", reason = "x" }]
[allow]
patterns = [{ id = "a1", pattern = "^foo$", reason = "y" }]
"#,
    )
    .unwrap();
    let r = lint_policy(&p, None);
    assert!(
        r.errors.iter().any(|e| e.contains("相同")),
        "{:?}",
        r.errors
    );

    // allow 过宽匹配 deny pattern
    let p = Policy::from_toml_str(
        r#"
[deny]
patterns = [{ id = "d1", pattern = "^rm -rf /$", reason = "x" }]
[allow]
patterns = [{ id = "a1", pattern = ".*", reason = "y" }]
"#,
    )
    .unwrap();
    let r = lint_policy(&p, None);
    assert!(
        r.errors.iter().any(|e| e.contains("冲突")),
        "{:?}",
        r.errors
    );

    // allow 放行已知危险命令
    let p = Policy::from_toml_str(
        r#"
[allow]
patterns = [{ id = "a1", pattern = "rm -rf /", reason = "y" }]
"#,
    )
    .unwrap();
    let r = lint_policy(&p, None);
    assert!(
        r.errors.iter().any(|e| e.contains("危险命令")),
        "{:?}",
        r.errors
    );

    // deny 命中已知安全命令：warning
    let p = Policy::from_toml_str(
        r#"
[deny]
patterns = [{ id = "d1", pattern = "^ls$", reason = "x" }]
"#,
    )
    .unwrap();
    let r = lint_policy(&p, None);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(
        r.warnings.iter().any(|w| w.contains("只读命令")),
        "{:?}",
        r.warnings
    );
}

#[test]
fn lint_detects_bad_regex_duplicate_ids_and_config_issues() {
    let p = Policy::from_toml_str(
        r#"
[deny]
patterns = [
  { id = "x", pattern = "([", reason = "" },
  { id = "x", pattern = "ok", reason = "" },
]
"#,
    )
    .unwrap();
    let r = lint_policy(&p, None);
    assert!(
        r.errors.iter().any(|e| e.contains("正则非法")),
        "{:?}",
        r.errors
    );
    assert!(
        r.errors.iter().any(|e| e.contains("重复")),
        "{:?}",
        r.errors
    );

    let p = Policy::from_toml_str(
        r#"
[defaults]
llm_review = true
[llm]
base_url = "ftp://bad"
model = ""
timeout_ms = 1
api_style = "weird"
api_key_env = "NONEXISTENT_KEY_XYZ"
[deny]
disabled = ["no.such.rule"]
"#,
    )
    .unwrap();
    let r = lint_policy(&p, None);
    assert!(
        r.errors.iter().any(|e| e.contains("base_url")),
        "{:?}",
        r.errors
    );
    assert!(
        r.errors.iter().any(|e| e.contains("model")),
        "{:?}",
        r.errors
    );
    assert!(
        r.errors.iter().any(|e| e.contains("api_style")),
        "{:?}",
        r.errors
    );
    assert!(
        r.warnings.iter().any(|w| w.contains("timeout_ms")),
        "{:?}",
        r.warnings
    );
    assert!(
        r.warnings.iter().any(|w| w.contains("no.such.rule")),
        "{:?}",
        r.warnings
    );
    assert!(
        r.warnings.iter().any(|w| w.contains("NONEXISTENT_KEY_XYZ")),
        "{:?}",
        r.warnings
    );
}

#[test]
fn load_policy_explicit_path_and_missing() {
    let dir = temp_dir("policy-load");
    let path = dir.join("custom.toml");
    write_file(&path, OFFLINE_POLICY);
    let (p, used) = load_policy(Some(&path)).expect("load explicit");
    assert_eq!(p.default_decision(), Decision::Allow);
    assert_eq!(used.as_deref(), Some(path.as_path()));

    let missing = dir.join("nope.toml");
    let err = load_policy(Some(&missing)).unwrap_err();
    assert!(err.contains("不存在"), "{}", err);

    // 显式路径优先于环境变量
    let resolved = resolve_policy_path(Some(Path::new("/tmp/zzz.toml")));
    assert_eq!(resolved.as_deref(), Some(Path::new("/tmp/zzz.toml")));
}

#[test]
fn lint_validates_effort_values() {
    for good in ["", "low", "medium", "high", "xhigh"] {
        let p = Policy::from_toml_str(&format!(
            "[llm]\nbase_url = \"http://127.0.0.1:15721/v1\"\napi_style = \"anthropic\"\neffort = \"{}\"\n",
            good
        ))
        .unwrap();
        let r = lint_policy(&p, None);
        assert!(
            !r.errors.iter().any(|e| e.contains("effort")),
            "effort={:?} should be accepted, errors={:?}",
            good,
            r.errors
        );
    }
    for bad in ["minimal", "LOW", "max", "turbo"] {
        let p = Policy::from_toml_str(&format!(
            "[llm]\nbase_url = \"http://127.0.0.1:15721/v1\"\napi_style = \"anthropic\"\neffort = \"{}\"\n",
            bad
        ))
        .unwrap();
        let r = lint_policy(&p, None);
        assert!(
            r.errors.iter().any(|e| e.contains("effort")),
            "effort={:?} should be rejected, errors={:?}",
            bad,
            r.errors
        );
    }
    // effort 在 openai 风格下仅 warning，不报 error
    let p = Policy::from_toml_str(
        "[llm]\nbase_url = \"http://127.0.0.1:15721/v1\"\napi_style = \"openai\"\neffort = \"low\"\n",
    )
    .unwrap();
    let r = lint_policy(&p, None);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(
        r.warnings.iter().any(|w| w.contains("effort")),
        "{:?}",
        r.warnings
    );
}

#[test]
fn defaults_allow_in_git_project_parsing_and_toggle() {
    let p = Policy::from_toml_str("").unwrap();
    assert!(p.defaults.allow_in_git_project, "默认应为 true");
    let p = Policy::from_toml_str("[defaults]\nallow_in_git_project = false\n").unwrap();
    assert!(!p.defaults.allow_in_git_project);

    let dir = temp_dir("policy-git-toggle");
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    let on = Policy::from_toml_str("[defaults]\nllm_review = false\n").unwrap();
    let v = evaluate("mystery-bin --flag", &dir, &on, None, false);
    assert_eq!(v.decision, Decision::Allow);
    assert_eq!(v.rule.as_deref(), Some("allow.git_project"));

    let off = Policy::from_toml_str(
        "[defaults]\nllm_review = false\n[allow]\ndisabled = [\"allow.git_project\"]\n",
    )
    .unwrap();
    let v = evaluate("mystery-bin --flag", &dir, &off, None, false);
    assert_eq!(v.decision, Decision::Allow);
    assert_eq!(v.source, Source::Default);

    let r = lint_policy(&on, None);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
}

#[test]
fn guardian_section_defaults_and_overrides() {
    let p = Policy::from_toml_str("").unwrap();
    assert!(p.guardian.enabled);
    assert_eq!(p.guardian.security_policy, "");
    assert_eq!(p.guardian.deny_threshold_basis_points, 9000);
    assert_eq!(p.guardian.max_prompt_chars, 16000);
    for host in [
        "amr-link.open-design.ai",
        "api.deepseek.com",
        "api.minimaxi.com",
        "agent.minimax.cn",
        "models.sjtu.edu.cn",
        "localhost",
        "127.0.0.1",
    ] {
        assert!(
            p.guardian.trusted_hosts.iter().any(|h| h == host),
            "默认 trusted_hosts 缺少 {}: {:?}",
            host,
            p.guardian.trusted_hosts
        );
    }

    // 部分字段的 [guardian] 仍继承其余默认值
    let partial = Policy::from_toml_str("[guardian]\nenabled = false\n").unwrap();
    assert!(!partial.guardian.enabled);
    assert_eq!(partial.guardian.deny_threshold_basis_points, 9000);
    assert!(!partial.guardian.trusted_hosts.is_empty());

    let q = Policy::from_toml_str(
        r#"
[guardian]
enabled = false
security_policy = "CUSTOM POLICY"
trusted_hosts = ["example.com", "localhost"]
deny_threshold_basis_points = 7500
max_prompt_chars = 4000
"#,
    )
    .unwrap();
    assert!(!q.guardian.enabled);
    assert_eq!(q.guardian.security_policy, "CUSTOM POLICY");
    assert_eq!(q.guardian.trusted_hosts, vec!["example.com", "localhost"]);
    assert_eq!(q.guardian.deny_threshold_basis_points, 7500);
    assert_eq!(q.guardian.max_prompt_chars, 4000);
}

#[test]
fn guardian_lint_validates_fields() {
    let bad = Policy::from_toml_str(
        "[defaults]\nllm_review = false\n[guardian]\ndeny_threshold_basis_points = 10001\ntrusted_hosts = []\n",
    )
    .unwrap();
    let r = lint_policy(&bad, None);
    assert!(!r.ok(), "{:?}", r);
    assert!(
        r.errors
            .iter()
            .any(|e| e.contains("deny_threshold_basis_points")),
        "{:?}",
        r.errors
    );
    assert!(
        r.errors.iter().any(|e| e.contains("trusted_hosts")),
        "{:?}",
        r.errors
    );

    let warn = Policy::from_toml_str(
        "[guardian]\ntrusted_hosts = [\"https://example.com/x\"]\nmax_prompt_chars = 100\n[defaults]\nllm_review = false\n",
    )
    .unwrap();
    let r = lint_policy(&warn, None);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(
        r.warnings.iter().any(|w| w.contains("trusted_hosts")),
        "{:?}",
        r.warnings
    );
    assert!(
        r.warnings.iter().any(|w| w.contains("max_prompt_chars")),
        "{:?}",
        r.warnings
    );
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("Guardian 不会调用模型")),
        "{:?}",
        r.warnings
    );

    // 仓库自带 policy.toml 应 lint 通过
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("policy.toml");
    let (rp, path) = load_policy(Some(&root)).unwrap();
    let report = lint_policy(&rp, path.as_deref());
    assert!(report.ok(), "根 policy.toml lint 失败: {:?}", report.errors);
}

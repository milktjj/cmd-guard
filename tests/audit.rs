mod common;
use cmd_guard::audit::{
    append_entry, civil_from_days, mask_sensitive, read_entries, resolve_audit_dir, utc_ymd,
    AuditEntry,
};
use cmd_guard::decision::{Decision, Source};
use cmd_guard::rules::Policy;
use common::temp_dir;

#[test]
fn civil_date_conversion() {
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(civil_from_days(19723), (2024, 1, 1));
    assert_eq!(utc_ymd(0), (1970, 1, 1));
    assert_eq!(utc_ymd(1_700_000_000), (2023, 11, 14));
    assert_eq!(utc_ymd(1_735_000_000), (2024, 12, 24));
}

#[test]
fn masking_hides_secrets() {
    assert_eq!(mask_sensitive("echo safe"), "echo safe");
    assert!(!mask_sensitive("sk-abcdefghijklmnop").contains("abcdefghijklmnop"));
    assert!(!mask_sensitive("ghp_abcdefghijklmnopqrstuvwxyz").contains("ghp_"));
    assert!(!mask_sensitive("Authorization: Bearer abcdefghijklmnop").contains("abcdefghijklmnop"));
    assert!(mask_sensitive("Authorization: Bearer abcdefghijklmnop").contains("***"));
    assert!(!mask_sensitive("API_KEY=supersecretvalue123").contains("supersecretvalue123"));
    assert!(mask_sensitive("API_KEY=supersecretvalue123").contains("***"));
    assert!(!mask_sensitive("https://user:hunter2@example.com/path").contains("hunter2"));
    assert!(mask_sensitive("https://user:hunter2@example.com/path").contains("***@example.com"));
    assert!(!mask_sensitive("AKIAABCDEFGHIJKLMNOP").contains("AKIAABCDEFGHIJKLMNOP"));
}

#[test]
fn append_and_read_roundtrip_with_masking() {
    let dir = temp_dir("audit-roundtrip");
    let mut policy = Policy::default();
    policy.audit.dir = dir.display().to_string();

    let raw_cmd = "curl -H 'Authorization: Bearer sk-topsecretkey123456' https://example.com";
    let entry = AuditEntry::new(
        "/tmp/proj",
        "session-1",
        "Bash",
        raw_cmd,
        Decision::Deny,
        Source::Rule,
        Some("deny.token_exfil".to_string()),
        "token 外发",
        12,
    );
    let path = append_entry(&policy, &entry).expect("append");
    assert!(path.exists());
    let name = path.file_name().unwrap().to_str().unwrap();
    assert!(
        name.starts_with("audit-") && name.ends_with(".jsonl"),
        "{}",
        name
    );

    let entries = read_entries(&dir);
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e["session_id"], "session-1");
    assert_eq!(e["cwd"], "/tmp/proj");
    assert_eq!(e["tool_name"], "Bash");
    assert_eq!(e["decision"], "deny");
    assert_eq!(e["source"], "rule");
    assert_eq!(e["rule"], "deny.token_exfil");
    assert_eq!(e["reason"], "token 外发");
    assert_eq!(e["elapsed_ms"], 12);
    let cmd = e["command"].as_str().unwrap();
    assert!(
        !cmd.contains("topsecretkey123456"),
        "command not masked: {}",
        cmd
    );
    assert!(cmd.contains("***"), "command not masked: {}", cmd);
    let ts = e["ts"].as_str().unwrap();
    assert!(ts.ends_with('Z') && ts.len() >= 20, "ts={}", ts);

    // 追加第二条，顺序保持
    let e2 = AuditEntry::new(
        "/tmp",
        "s2",
        "Bash",
        "ls",
        Decision::Allow,
        Source::Rule,
        Some("allow.readonly".into()),
        "ok",
        1,
    );
    append_entry(&policy, &e2).unwrap();
    let entries = read_entries(&dir);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[1]["command"], "ls");
}

#[test]
fn audit_disabled_writes_nothing() {
    let dir = temp_dir("audit-disabled");
    let mut policy = Policy::default();
    policy.audit.dir = dir.display().to_string();
    policy.audit.enabled = false;
    let entry = AuditEntry::new(
        "/tmp",
        "s",
        "Bash",
        "ls",
        Decision::Allow,
        Source::Rule,
        None,
        "ok",
        0,
    );
    let p = append_entry(&policy, &entry).expect("disabled is ok");
    assert!(p.as_os_str().is_empty());
    assert!(read_entries(&dir).is_empty());
}

#[test]
fn read_missing_dir_is_empty() {
    let dir = temp_dir("audit-missing").join("does-not-exist");
    assert!(read_entries(&dir).is_empty());
}

#[test]
fn write_failure_returns_error_not_panic() {
    let dir = temp_dir("audit-file-as-dir");
    let file = dir.join("not-a-dir");
    common::write_file(&file, "x");
    let mut policy = Policy::default();
    policy.audit.dir = file.display().to_string();
    let entry = AuditEntry::new(
        "/tmp",
        "s",
        "Bash",
        "ls",
        Decision::Allow,
        Source::Rule,
        None,
        "ok",
        0,
    );
    assert!(append_entry(&policy, &entry).is_err());
}

#[test]
fn resolve_audit_dir_defaults_to_orca_path() {
    let mut policy = Policy::default();
    policy.audit.dir = String::new();
    let saved = std::env::var_os("CMD_GUARD_AUDIT_DIR");
    std::env::remove_var("CMD_GUARD_AUDIT_DIR");
    let dir = resolve_audit_dir(&policy);
    assert!(dir.ends_with(".orca/cmd-guard"), "{}", dir.display());
    if let Some(s) = saved {
        std::env::set_var("CMD_GUARD_AUDIT_DIR", s);
    }
    policy.audit.dir = "/tmp/custom-audit".to_string();
    let dir = resolve_audit_dir(&policy);
    assert_eq!(dir, std::path::PathBuf::from("/tmp/custom-audit"));
}

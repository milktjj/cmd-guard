//! 内置 Bash 规则集：deny（危险）与 allow（只读/无副作用）。

use crate::lexer::{command_basename, current_git_branch, ParsedCommand, Segment};
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

const INTERPRETERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "python", "python3", "perl", "ruby", "node",
    "php", "lua",
];
const NET_CMDS: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "ftp", "telnet",
    "rsync", "http", "fetch",
];

pub fn builtin_rule_ids() -> Vec<&'static str> {
    vec![
        "deny.rm_rf_root",
        "deny.rm_rf_home",
        "deny.rm_rf_dot",
        "deny.dd_dev",
        "deny.mkfs",
        "deny.wipefs",
        "deny.sensitive_write",
        "deny.write_block_device",
        "deny.token_exfil",
        "deny.git_push_force_main",
        "deny.chmod_recursive_root",
        "deny.chown_recursive_root",
        "deny.fork_bomb",
        "deny.curl_pipe_sh",
        "deny.system_shutdown",
        "allow.assignment",
        "allow.cd",
        "allow.echo",
        "allow.readonly",
        "allow.git_readonly",
    ]
}

fn enabled(disabled: &[String], id: &str) -> bool {
    !disabled.iter().any(|d| d == id)
}

// ---------------------------------------------------------------------------
// 路径与敏感信息辅助
// ---------------------------------------------------------------------------

fn normalize_home(s: &str) -> String {
    s.replace("${HOME}", "~").replace("$HOME", "~")
}

fn is_sensitive_path(arg: &str) -> Option<&'static str> {
    if arg.is_empty() {
        return None;
    }
    let norm = normalize_home(arg);
    for comp in norm.split('/') {
        match comp {
            ".ssh" => return Some("SSH 配置目录 ~/.ssh"),
            ".aws" => return Some("AWS 凭据目录 ~/.aws"),
            ".gnupg" => return Some("GPG 目录 ~/.gnupg"),
            _ => {}
        }
    }
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    if matches!(base, "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa") {
        return Some("SSH 私钥文件");
    }
    if base == ".env"
        || (base.starts_with(".env.")
            && !matches!(base, ".env.example" | ".env.sample" | ".env.template"))
    {
        return Some(".env 密钥文件");
    }
    if base == ".netrc" || base == ".git-credentials" {
        return Some("凭据文件");
    }
    if norm == "/etc/passwd"
        || norm == "/etc/shadow"
        || norm == "/etc/sudoers"
        || norm.starts_with("/etc/sudoers.d/")
    {
        return Some("系统账户/权限文件");
    }
    None
}

fn is_safe_dev(target: &str) -> bool {
    matches!(
        target,
        "/dev/null" | "/dev/zero" | "/dev/tty" | "/dev/stdin" | "/dev/stdout" | "/dev/stderr"
            | "/dev/random" | "/dev/urandom" | "/dev/full" | "/dev/console"
    ) || target.starts_with("/dev/fd/")
        || target.starts_with("/dev/pts/")
        || target.starts_with("/dev/shm/")
}

fn is_block_device_write(target: &str) -> bool {
    target.starts_with("/dev/") && !is_safe_dev(target)
}

/// 危险系统目录 / 根目录 / 主目录判断。
fn dangerous_dir_target(target: &str) -> Option<&'static str> {
    let norm = normalize_home(target);
    let trimmed = norm.trim_end_matches('/');
    let t = if trimmed.is_empty() { "/" } else { trimmed };
    if t == "/" || t == "/*" {
        return Some("根目录 /");
    }
    const DIRS: &[&str] = &[
        "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/System", "/Library", "/Users",
        "/home", "/var", "/opt", "/boot", "/dev", "/private/etc", "/private/var",
    ];
    for d in DIRS {
        if let Some(rest) = t.strip_prefix(d) {
            if rest.is_empty() || rest == "/*" {
                return Some("系统目录");
            }
        }
    }
    if t == "~" || t == "~/*" {
        return Some("用户主目录");
    }
    if let Ok(home) = std::env::var("HOME") {
        let h = home.trim_end_matches('/');
        if !h.is_empty() && (t == h || t == format!("{}/*", h)) {
            return Some("用户主目录");
        }
    }
    None
}

fn secret_env_var_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\$\{?[A-Z_][A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIALS?)[A-Z0-9_]*\}?",
        )
        .unwrap()
    })
}

fn token_literal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:sk-[A-Za-z0-9_-]{10,}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|xox[baprs]-[A-Za-z0-9-]{8,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|Bearer\s+[A-Za-z0-9._~+/=-]{8,})").unwrap()
    })
}

fn dotenv_raw_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:^|[^A-Za-z0-9_.-])\.env((?:\.[A-Za-z0-9_-]+)?)").unwrap()
    })
}

fn raw_has_secret_indicator(raw: &str) -> bool {
    if secret_env_var_re().is_match(raw) || token_literal_re().is_match(raw) {
        return true;
    }
    let lower = raw.to_ascii_lowercase();
    if lower.contains("id_rsa")
        || lower.contains("id_ed25519")
        || lower.contains("id_ecdsa")
        || lower.contains("/.ssh")
        || lower.contains("~/.ssh")
        || lower.contains("/.aws")
        || lower.contains("~/.aws")
        || lower.contains("/.gnupg")
        || lower.contains("~/.gnupg")
        || lower.contains(".netrc")
        || lower.contains("security find-generic-password")
        || lower.contains("printenv")
    {
        return true;
    }
    for cap in dotenv_raw_re().captures_iter(raw) {
        let suffix = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let suf_lower = suffix.to_ascii_lowercase();
        if suf_lower.is_empty()
            || !(suf_lower == ".example" || suf_lower == ".sample" || suf_lower == ".template")
        {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// 全局 deny
// ---------------------------------------------------------------------------

fn fork_bomb_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([A-Za-z_:][A-Za-z0-9_:]*)\s*\(\s*\)\s*\{([^}]*)\}").unwrap())
}

fn is_fork_bomb(raw: &str) -> bool {
    for cap in fork_bomb_re().captures_iter(raw) {
        let name = &cap[1];
        let body = &cap[2];
        if body.contains('|') && body.contains('&') && body.matches(name).count() >= 2 {
            return true;
        }
    }
    false
}

fn curl_pipe_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(?:sh|bash|zsh|dash|ksh|fish|ash|eval|source)\b[^\n;|&]*(?:\$\(\s*|(?:<|>)\()\s*(?:curl|wget)\b"#,
        )
        .unwrap()
    })
}

fn source_procsub_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:^|[;&|]\s*)(?:source|\.)\s+<\(\s*(?:curl|wget)\b"#).unwrap()
    })
}

fn is_pipe_download_exec(parsed: &ParsedCommand) -> Option<String> {
    // 按顶层段的 sep == Pipe 构造管道链
    let mut chain: Vec<&Segment> = Vec::new();
    let mut chains: Vec<Vec<&Segment>> = Vec::new();
    for seg in parsed.segments.iter() {
        if seg.sep == crate::lexer::Separator::Pipe && !chain.is_empty() {
            chain.push(seg);
        } else {
            if !chain.is_empty() {
                chains.push(std::mem::take(&mut chain));
            }
            chain.push(seg);
        }
    }
    if !chain.is_empty() {
        chains.push(chain);
    }
    for ch in chains {
        let mut saw_download = false;
        for seg in &ch {
            if seg.argv.is_empty() {
                continue;
            }
            let base = command_basename(&seg.argv[0]);
            if !saw_download && matches!(base, "curl" | "wget" | "fetch") {
                saw_download = true;
                continue;
            }
            if saw_download && INTERPRETERS.contains(&base) {
                return Some(format!("下载工具输出管道给解释器 {} 执行", base));
            }
        }
    }
    None
}

pub fn global_deny(
    parsed: &ParsedCommand,
    _cwd: &Path,
    disabled: &[String],
) -> Option<(String, String)> {
    if enabled(disabled, "deny.fork_bomb") && is_fork_bomb(&parsed.raw) {
        return Some((
            "deny.fork_bomb".to_string(),
            "检测到 fork bomb（递归自我管道后台函数）".to_string(),
        ));
    }
    if enabled(disabled, "deny.curl_pipe_sh") {
        if let Some(detail) = is_pipe_download_exec(parsed) {
            return Some(("deny.curl_pipe_sh".to_string(), format!("curl/wget 管道执行: {}", detail)));
        }
        if curl_pipe_re().is_match(&parsed.raw) || source_procsub_re().is_match(&parsed.raw) {
            return Some((
                "deny.curl_pipe_sh".to_string(),
                "通过命令替换/进程替换执行 curl/wget 下载的内容".to_string(),
            ));
        }
    }
    None
}

/// token 外发单独暴露，便于规则引擎放在逐段 deny（如敏感路径写入）之后判定。
pub fn global_token_exfil(parsed: &ParsedCommand, disabled: &[String]) -> Option<(String, String)> {
    if enabled(disabled, "deny.token_exfil") {
        if let Some(reason) = detect_token_exfil(parsed) {
            return Some(("deny.token_exfil".to_string(), reason));
        }
    }
    None
}

fn is_net_segment(seg: &Segment) -> bool {
    if seg.argv.is_empty() {
        return false;
    }
    NET_CMDS.contains(&command_basename(&seg.argv[0]))
}

fn is_secret_source_segment(seg: &Segment) -> bool {
    if seg.argv.is_empty() {
        return false;
    }
    let base = command_basename(&seg.argv[0]);
    if matches!(base, "env" | "printenv" | "set") {
        return true;
    }
    if base == "security" {
        return seg.argv[1..].iter().any(|a| a.contains("find-generic-password") || a.contains("find-internet-password"));
    }
    if matches!(
        base,
        "cat" | "head" | "tail" | "base64" | "gzip" | "xz" | "bzip2" | "xxd" | "strings" | "od"
            | "grep" | "rg" | "sed" | "awk" | "less" | "more"
    ) {
        return seg.argv[1..]
            .iter()
            .any(|a| !a.starts_with('-') && is_sensitive_path(a).is_some());
    }
    false
}

fn detect_token_exfil(parsed: &ParsedCommand) -> Option<String> {
    let has_net = parsed.segments.iter().any(is_net_segment);
    if !has_net {
        return None;
    }
    // 1) 整串含密钥变量/令牌字面量/敏感文件路径 + 存在网络命令
    if raw_has_secret_indicator(&parsed.raw) {
        return Some("命令同时包含网络工具与密钥/令牌/敏感文件引用，疑似 token 外发".to_string());
    }
    // 2) 管道链：敏感数据源 -> 网络命令
    let mut chain: Vec<&Segment> = Vec::new();
    let mut chains: Vec<Vec<&Segment>> = Vec::new();
    for seg in parsed.segments.iter() {
        if seg.sep == crate::lexer::Separator::Pipe && !chain.is_empty() {
            chain.push(seg);
        } else {
            if !chain.is_empty() {
                chains.push(std::mem::take(&mut chain));
            }
            chain.push(seg);
        }
    }
    if !chain.is_empty() {
        chains.push(chain);
    }
    for ch in chains {
        let mut saw_secret = false;
        for seg in &ch {
            if is_secret_source_segment(seg) {
                saw_secret = true;
            } else if saw_secret && is_net_segment(seg) {
                return Some("敏感数据通过管道发送到网络工具，疑似 token 外发".to_string());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 逐段 deny
// ---------------------------------------------------------------------------

fn rm_dangerous(argv: &[String]) -> Option<(String, String)> {
    if argv.is_empty() || command_basename(&argv[0]) != "rm" {
        return None;
    }
    let mut recursive = false;
    let mut force = false;
    let mut no_preserve_root = false;
    let mut end_opts = false;
    let mut targets: Vec<&str> = Vec::new();
    for a in &argv[1..] {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            match a.as_str() {
                "--recursive" => recursive = true,
                "--force" => force = true,
                "--no-preserve-root" => no_preserve_root = true,
                _ => {}
            }
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'r' | 'R' => recursive = true,
                    'f' => force = true,
                    _ => {}
                }
            }
            continue;
        }
        targets.push(a.as_str());
    }
    let _ = force;
    if targets.is_empty() {
        return None;
    }
    for t in targets {
        let norm = normalize_home(t);
        let trimmed = norm.trim_end_matches('/');
        if recursive {
            if trimmed == "." || trimmed == ".." || norm == "./" || norm == "../" {
                return Some((
                    "deny.rm_rf_dot".to_string(),
                    format!("递归删除当前/上级目录: rm ... {}", t),
                ));
            }
            if let Some(kind) = dangerous_dir_target(t) {
                if kind == "用户主目录" {
                    return Some((
                        "deny.rm_rf_home".to_string(),
                        format!("递归删除用户主目录: rm ... {}", t),
                    ));
                }
                return Some((
                    "deny.rm_rf_root".to_string(),
                    format!("递归删除{}: rm ... {}", kind, t),
                ));
            }
        } else if no_preserve_root {
            if let Some(kind) = dangerous_dir_target(t) {
                if kind == "根目录 /" {
                    return Some((
                        "deny.rm_rf_root".to_string(),
                        format!("--no-preserve-root 删除根目录: {}", t),
                    ));
                }
            }
        }
    }
    None
}

fn dd_dangerous(argv: &[String]) -> Option<(String, String)> {
    if argv.is_empty() || command_basename(&argv[0]) != "dd" {
        return None;
    }
    for a in &argv[1..] {
        if let Some(target) = a.strip_prefix("of=") {
            if target.starts_with("/dev/") && !is_safe_dev(target) {
                return Some((
                    "deny.dd_dev".to_string(),
                    format!("dd 写入设备文件: {}", a),
                ));
            }
        }
    }
    None
}

fn mkfs_dangerous(argv: &[String]) -> Option<(String, String)> {
    if argv.is_empty() {
        return None;
    }
    let base = command_basename(&argv[0]);
    if base.starts_with("mkfs") {
        return Some((
            "deny.mkfs".to_string(),
            format!("格式化文件系统命令: {}", base),
        ));
    }
    if base == "wipefs" {
        return Some((
            "deny.wipefs".to_string(),
            "擦除文件系统签名命令: wipefs".to_string(),
        ));
    }
    None
}

fn shutdown_dangerous(argv: &[String]) -> Option<(String, String)> {
    if argv.is_empty() {
        return None;
    }
    let base = command_basename(&argv[0]);
    if matches!(base, "shutdown" | "reboot" | "halt" | "poweroff") {
        return Some((
            "deny.system_shutdown".to_string(),
            format!("系统关机/重启命令: {}", base),
        ));
    }
    None
}

fn collect_redirect_targets(seg: &Segment) -> Option<(String, String)> {
    for r in &seg.redirects {
        if r.is_output() {
            if let Some(kind) = is_sensitive_path(&r.target) {
                return Some((
                    "deny.sensitive_write".to_string(),
                    format!("写重定向指向敏感路径 {}（{}）", r.target, kind),
                ));
            }
            if is_block_device_write(&r.target) {
                return Some((
                    "deny.write_block_device".to_string(),
                    format!("写重定向指向设备文件: {}", r.target),
                ));
            }
        }
    }
    None
}

fn sensitive_write_dangerous(seg: &Segment) -> Option<(String, String)> {
    if let Some(hit) = collect_redirect_targets(seg) {
        return Some(hit);
    }
    let argv = &seg.argv;
    if argv.is_empty() {
        return None;
    }
    let base = command_basename(&argv[0]);
    let mut candidates: Vec<&str> = Vec::new();
    let mut first_target = true;

    match base {
        "tee" => {
            for a in &argv[1..] {
                if !a.starts_with('-') {
                    candidates.push(a);
                }
            }
        }
        "cp" | "mv" | "install" | "ln" | "rsync" | "rm" | "rmdir" | "unlink" | "touch"
        | "truncate" | "mkdir" | "shred" => {
            for a in &argv[1..] {
                if a == "--" {
                    continue;
                }
                if a.starts_with('-') {
                    continue;
                }
                candidates.push(a);
            }
        }
        "chmod" | "chown" | "chgrp" => {
            for a in &argv[1..] {
                if a.starts_with('-') || a == "--" {
                    continue;
                }
                if first_target {
                    // 第一个非选项参数是 mode / owner，不是目标
                    first_target = false;
                    continue;
                }
                candidates.push(a);
            }
        }
        "sed" | "perl" => {
            let in_place = argv[1..].iter().any(|a| {
                a == "-i" || a.starts_with("-i") || a == "--in-place" || a.starts_with("--in-place=")
            });
            if !in_place {
                return None;
            }
            for a in &argv[1..] {
                if a.starts_with('-') || a == "--" {
                    continue;
                }
                candidates.push(a);
            }
        }
        "dd" => {
            for a in &argv[1..] {
                if let Some(t) = a.strip_prefix("of=") {
                    candidates.push(t);
                }
            }
        }
        "curl" => {
            let mut it = argv[1..].iter();
            while let Some(a) = it.next() {
                if a == "-o" || a == "--output" || a == "--output-dir" {
                    if let Some(v) = it.next() {
                        candidates.push(v);
                    }
                } else if let Some(v) = a.strip_prefix("--output=") {
                    candidates.push(v);
                }
            }
        }
        "wget" => {
            let mut it = argv[1..].iter();
            while let Some(a) = it.next() {
                if a == "-O" || a == "--output-document" {
                    if let Some(v) = it.next() {
                        candidates.push(v);
                    }
                } else if let Some(v) = a.strip_prefix("--output-document=") {
                    candidates.push(v);
                }
            }
        }
        _ => return None,
    }

    for c in candidates {
        if let Some(kind) = is_sensitive_path(c) {
            return Some((
                "deny.sensitive_write".to_string(),
                format!("{} 修改/写入敏感路径 {}（{}）", base, c, kind),
            ));
        }
        if is_block_device_write(c) {
            return Some((
                "deny.write_block_device".to_string(),
                format!("{} 指向设备文件: {}", base, c),
            ));
        }
    }
    None
}

fn recursive_chmod_chown(seg: &Segment) -> Option<(String, String)> {
    let argv = &seg.argv;
    if argv.is_empty() {
        return None;
    }
    let base = command_basename(&argv[0]);
    if base != "chmod" && base != "chown" && base != "chgrp" {
        return None;
    }
    let mut recursive = false;
    let mut positional: Vec<&str> = Vec::new();
    for a in &argv[1..] {
        if a == "--" {
            continue;
        }
        if a.starts_with("--") {
            if a == "--recursive" {
                recursive = true;
            }
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            if a[1..].contains('R') {
                recursive = true;
            }
            continue;
        }
        positional.push(a);
    }
    if !recursive || positional.len() < 2 {
        return None;
    }
    let targets = &positional[1..];
    for t in targets {
        if let Some(kind) = dangerous_dir_target(t) {
            let id = if base == "chmod" {
                "deny.chmod_recursive_root"
            } else {
                "deny.chown_recursive_root"
            };
            return Some((
                id.to_string(),
                format!("递归 {} 作用于{}: {}", base, kind, t),
            ));
        }
    }
    None
}

fn git_push_force(argv: &[String], cwd: &Path) -> Option<(String, String)> {
    if argv.is_empty() || command_basename(&argv[0]) != "git" {
        return None;
    }
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--version" || a == "--help" || a == "-v" {
            return None;
        }
        if matches!(
            a.as_str(),
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix"
                | "--config-env" | "--exec-path"
        ) {
            i += 2;
            continue;
        }
        if a.starts_with("--git-dir=")
            || a.starts_with("--work-tree=")
            || a.starts_with("--namespace=")
            || a.starts_with("--exec-path=")
            || a.starts_with("--config-env=")
            || (a.starts_with("-C") && a.len() > 2)
            || (a.starts_with("-c") && a.len() > 2)
        {
            i += 1;
            continue;
        }
        if matches!(
            a.as_str(),
            "--no-pager" | "-p" | "--paginate" | "--bare" | "--no-replace-objects"
                | "--literal-pathspecs" | "--glob-pathspecs" | "--noglob-pathspecs"
                | "--icase-pathspecs" | "--no-optional-locks"
        ) {
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            return None;
        }
        break;
    }
    if i >= argv.len() || argv[i] != "push" {
        return None;
    }
    i += 1;
    let mut force = false;
    let mut positionals: Vec<&str> = Vec::new();
    while i < argv.len() {
        let a = &argv[i];
        if a == "--" {
            i += 1;
            while i < argv.len() {
                positionals.push(&argv[i]);
                i += 1;
            }
            break;
        }
        if a == "--force" || a == "-f" {
            force = true;
            i += 1;
            continue;
        }
        if a == "--force-with-lease" || a.starts_with("--force-with-lease=") {
            force = true;
            i += 1;
            continue;
        }
        if a == "--repo" || a == "--receive-pack" || a == "--exec" || a == "-o" || a == "--push-option" {
            i += 2;
            continue;
        }
        if a.starts_with("--") {
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            if a[1..].chars().any(|c| c == 'f') {
                force = true;
            }
            i += 1;
            continue;
        }
        positionals.push(a);
        i += 1;
    }

    let refspecs: &[&str] = if positionals.len() > 1 {
        &positionals[1..]
    } else {
        &[]
    };

    let is_force_ref = |spec: &str| -> bool {
        force || spec.starts_with('+')
    };
    let target_branch = |spec: &str| -> Option<String> {
        let s = spec.trim_start_matches('+');
        let dst = if let Some((_src, dst)) = s.split_once(':') {
            dst
        } else {
            s
        };
        let dst = dst.trim_start_matches("refs/heads/");
        if dst == "main" || dst == "master" {
            Some(dst.to_string())
        } else {
            None
        }
    };

    if refspecs.is_empty() {
        if force {
            if let Some(branch) = current_git_branch(cwd) {
                if branch == "main" || branch == "master" {
                    return Some((
                        "deny.git_push_force_main".to_string(),
                        format!("强制推送到受保护分支 {}: git push --force", branch),
                    ));
                }
            }
        }
        return None;
    }

    for spec in refspecs {
        if !is_force_ref(spec) {
            continue;
        }
        if let Some(branch) = target_branch(spec) {
            return Some((
                "deny.git_push_force_main".to_string(),
                format!("强制推送到受保护分支 {}: git push ... {}", branch, spec),
            ));
        }
    }
    None
}



fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./-+=:@%,~".contains(c))
    {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn find_exec_deny(seg: &Segment, cwd: &Path, disabled: &[String]) -> Option<(String, String)> {
    let argv = &seg.argv;
    let mut i = 1;
    while i < argv.len() {
        let a = &argv[i];
        if matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
            let mut sub: Vec<String> = Vec::new();
            i += 1;
            while i < argv.len() && argv[i] != ";" && argv[i] != "+" {
                sub.push(argv[i].clone());
                i += 1;
            }
            if !sub.is_empty() {
                let quoted: Vec<String> = sub.iter().map(|x| shell_quote(x)).collect();
                let parsed = crate::lexer::parse(&quoted.join(" "));
                for sub_seg in &parsed.segments {
                    if let Some(hit) = segment_deny_inner(sub_seg, cwd, disabled) {
                        return Some(hit);
                    }
                }
            }
        }
        i += 1;
    }
    None
}

pub fn segment_deny(
    seg: &Segment,
    _parsed: &ParsedCommand,
    cwd: &Path,
    disabled: &[String],
) -> Option<(String, String)> {
    segment_deny_inner(seg, cwd, disabled)
}

fn segment_deny_inner(
    seg: &Segment,
    cwd: &Path,
    disabled: &[String],
) -> Option<(String, String)> {
    if enabled(disabled, "deny.rm_rf_root")
        || enabled(disabled, "deny.rm_rf_home")
        || enabled(disabled, "deny.rm_rf_dot")
    {
        if let Some((id, reason)) = rm_dangerous(&seg.argv) {
            if enabled(disabled, &id) {
                return Some((id, reason));
            }
        }
    }
    // `find ... -exec rm -rf / ...` 之类：把 -exec 后的子命令按普通段再判一次 deny。
    if !seg.argv.is_empty() && command_basename(&seg.argv[0]) == "find" {
        if let Some(hit) = find_exec_deny(seg, cwd, disabled) {
            return Some(hit);
        }
    }
    if enabled(disabled, "deny.dd_dev") {
        if let Some(hit) = dd_dangerous(&seg.argv) {
            return Some(hit);
        }
    }
    if enabled(disabled, "deny.mkfs") || enabled(disabled, "deny.wipefs") {
        if let Some((id, reason)) = mkfs_dangerous(&seg.argv) {
            if enabled(disabled, &id) {
                return Some((id, reason));
            }
        }
    }
    if enabled(disabled, "deny.sensitive_write") || enabled(disabled, "deny.write_block_device") {
        if let Some((id, reason)) = sensitive_write_dangerous(seg) {
            if enabled(disabled, &id) {
                return Some((id, reason));
            }
        }
    }
    if enabled(disabled, "deny.git_push_force_main") {
        if let Some(hit) = git_push_force(&seg.argv, cwd) {
            return Some(hit);
        }
    }
    if enabled(disabled, "deny.chmod_recursive_root") || enabled(disabled, "deny.chown_recursive_root") {
        if let Some((id, reason)) = recursive_chmod_chown(seg) {
            if enabled(disabled, &id) {
                return Some((id, reason));
            }
        }
    }
    if enabled(disabled, "deny.system_shutdown") {
        if let Some(hit) = shutdown_dangerous(&seg.argv) {
            return Some(hit);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 逐段 allow
// ---------------------------------------------------------------------------

const READONLY_CMDS: &[&str] = &[
    "ls", "cat", "head", "tail", "rg", "grep", "egrep", "fgrep", "find", "pwd", "wc", "which",
    "stat", "file", "du", "df", "uname", "whoami", "id", "date", "realpath", "readlink",
    "basename", "dirname", "tree", "diff", "cmp", "comm", "sort", "uniq", "tr", "cut", "column",
    "nl", "rev", "tac", "fold", "fmt", "paste", "join", "od", "hexdump", "strings", "xxd", "md5",
    "md5sum", "shasum", "sha1sum", "sha256sum", "sha512sum", "cksum", "type", "groups", "getconf",
    "nproc", "arch", "sw_vers", "hostname", "uptime", "ps", "pgrep", "lsof",
];

fn has_output_redirect_side_effect(seg: &Segment) -> bool {
    for r in &seg.redirects {
        if r.is_fd_dup() {
            continue;
        }
        if r.is_output() {
            // 仅允许丢弃到 /dev/null
            if r.target != "/dev/null" {
                return true;
            }
        }
    }
    false
}

fn args_reference_sensitive(argv: &[String]) -> bool {
    argv.iter()
        .skip(1)
        .any(|a| !a.starts_with('-') && is_sensitive_path(a).is_some())
}

fn find_is_safe(argv: &[String]) -> bool {
    const BAD: &[&str] = &[
        "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf",
        "-fls",
    ];
    for a in &argv[1..] {
        if BAD.contains(&a.as_str()) {
            return false;
        }
    }
    true
}

fn git_global_skip(argv: &[String], i: &mut usize) -> Option<bool> {
    // 返回 Some(true)=跳过了一个全局选项；Some(false)=遇到子命令；None=未知选项
    let a = &argv[*i];
    if a == "--version" || a == "--help" {
        *i += 1;
        return Some(true);
    }
    // 注意：-c / --config-env / --exec-path 可改变 git 行为（如 core.fsmonitor 执行命令），
    // 因此不自动放行（交给模型/人工）。
    if a == "-c"
        || (a.starts_with("-c") && a.len() > 2)
        || a == "--config-env"
        || a.starts_with("--config-env=")
        || a == "--exec-path"
        || a.starts_with("--exec-path=")
    {
        return None;
    }
    if matches!(
        a.as_str(),
        "-C" | "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix"
    ) {
        *i += 2;
        return Some(true);
    }
    if a.starts_with("--git-dir=")
        || a.starts_with("--work-tree=")
        || a.starts_with("--namespace=")
        || a.starts_with("--super-prefix=")
        || (a.starts_with("-C") && a.len() > 2)
    {
        *i += 1;
        return Some(true);
    }
    if matches!(
        a.as_str(),
        "--no-pager" | "-p" | "--paginate" | "--bare" | "--no-replace-objects"
            | "--literal-pathspecs" | "--glob-pathspecs" | "--noglob-pathspecs"
            | "--icase-pathspecs" | "--no-optional-locks"
    ) {
        *i += 1;
        return Some(true);
    }
    if a.starts_with('-') {
        return None;
    }
    Some(false)
}

fn git_args_readonly(args: &[String]) -> bool {
    for a in args {
        if a == "--output" || a.starts_with("--output=") || a == "--ext-diff" {
            return false;
        }
        if a == "--open-files-in-pager" || a.starts_with("--open-files-in-pager=") {
            return false;
        }
        if a == "-O" || a.starts_with("-O") {
            return false;
        }
    }
    true
}

fn git_readonly(argv: &[String]) -> Option<&'static str> {
    if argv.is_empty() || command_basename(&argv[0]) != "git" {
        return None;
    }
    let mut i = 1usize;
    let mut saw_version = false;
    loop {
        if i >= argv.len() {
            return if saw_version { Some("allow.git_readonly") } else { None };
        }
        if argv[i] == "--version" {
            return Some("allow.git_readonly");
        }
        match git_global_skip(argv, &mut i) {
            Some(true) => {
                saw_version = false;
                continue;
            }
            Some(false) => break,
            None => return None,
        }
    }
    if i >= argv.len() {
        return None;
    }
    let sub = argv[i].as_str();
    let args = &argv[i + 1..];

    if matches!(sub, "version") {
        return Some("allow.git_readonly");
    }
    if matches!(sub, "status" | "diff" | "log" | "show" | "blame" | "rev-parse" | "ls-files")
        || matches!(
            sub,
            "ls-tree" | "describe" | "shortlog" | "name-rev" | "merge-base" | "show-ref"
                | "for-each-ref" | "check-ignore" | "count-objects" | "whatchanged" | "cat-file"
                | "grep"
        )
    {
        if !git_args_readonly(args) {
            return None;
        }
        return Some("allow.git_readonly");
    }
    match sub {
        "branch" => {
            let mut ok = true;
            for a in args {
                if a.starts_with('-') {
                    if matches!(
                        a.as_str(),
                        "-d" | "-D" | "-m" | "-M" | "-c" | "-C" | "-f" | "--delete" | "--move"
                            | "--copy" | "--force" | "-u" | "--set-upstream-to" | "--track"
                            | "--unset-upstream" | "--edit-description"
                    ) {
                        ok = false;
                    }
                } else if a == "--list" || a == "--show-current" {
                    // handled above
                } else {
                    // 位置参数表示创建/重命名分支
                    ok = false;
                }
            }
            if ok {
                Some("allow.git_readonly")
            } else {
                None
            }
        }
        "tag" => {
            if args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "-d" | "-D" | "-a" | "-s" | "-u" | "-f" | "-m" | "--delete" | "--annotate"
                        | "--sign" | "--force" | "--message" | "--file" | "--local-user"
                )
            }) {
                return None;
            }
            if args.is_empty() {
                return Some("allow.git_readonly");
            }
            let listing = args.iter().any(|a| {
                a == "-l"
                    || a == "--list"
                    || a.starts_with("--list=")
                    || a == "-n"
                    || a.starts_with("-n")
                    || a == "--sort"
                    || a.starts_with("--sort=")
                    || a == "--contains"
                    || a.starts_with("--contains=")
                    || a == "--points-at"
                    || a.starts_with("--points-at=")
                    || a == "--merged"
                    || a.starts_with("--merged=")
                    || a == "--no-merged"
                    || a.starts_with("--no-merged=")
                    || a == "--verify"
                    || a == "-v"
                    || a == "--format"
                    || a.starts_with("--format=")
            });
            if listing {
                return Some("allow.git_readonly");
            }
            if args.iter().any(|a| !a.starts_with('-')) {
                // `git tag v1.0` 创建标签
                return None;
            }
            Some("allow.git_readonly")
        }
        "remote" => {
            if args.is_empty()
                || args.iter().all(|a| *a == "-v" || *a == "--verbose")
                || args.first().map(|s| s.as_str()) == Some("show")
                || args.first().map(|s| s.as_str()) == Some("get-url")
            {
                Some("allow.git_readonly")
            } else {
                None
            }
        }
        "config" => {
            let read_flag = args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "--get" | "--get-all" | "--get-regexp" | "--list" | "-l" | "--show-origin"
                )
            });
            let positional = args.iter().filter(|a| !a.starts_with('-')).count();
            if read_flag || (positional == 1 && !args.iter().any(|a| a == "--add" || a == "--unset" || a == "--replace-all")) {
                Some("allow.git_readonly")
            } else {
                None
            }
        }
        "stash" => {
            if args.is_empty()
                || args.first().map(|s| s.as_str()) == Some("list")
                || args.first().map(|s| s.as_str()) == Some("show")
            {
                Some("allow.git_readonly")
            } else {
                None
            }
        }
        "reflog" => {
            if args.is_empty()
                || args.first().map(|s| s.as_str()) == Some("show")
                || args.iter().all(|a| a.starts_with('-'))
            {
                Some("allow.git_readonly")
            } else {
                None
            }
        }
        "worktree" => {
            if args.is_empty() || args.first().map(|s| s.as_str()) == Some("list") {
                Some("allow.git_readonly")
            } else {
                None
            }
        }
        "submodule" => {
            if args.first().map(|s| s.as_str()) == Some("status")
                || args.first().map(|s| s.as_str()) == Some("summary")
            {
                Some("allow.git_readonly")
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn segment_allow(seg: &Segment, disabled: &[String]) -> Option<(String, String)> {
    // sudo / doas 提权后不自动放行
    if seg.wrappers.iter().any(|w| w == "sudo" || w == "doas") {
        return None;
    }
    if has_output_redirect_side_effect(seg) {
        return None;
    }
    // 输入重定向指向敏感文件也不放行
    for r in &seg.redirects {
        if r.is_input() || r.op.ends_with('<') && r.op != "<<" && r.op != "<<<" {
            if is_sensitive_path(&r.target).is_some() {
                return None;
            }
        }
    }
    let argv = &seg.argv;
    if argv.is_empty() {
        if !seg.redirects.is_empty() {
            return None;
        }
        if !seg.env_assignments.is_empty() && enabled(disabled, "allow.assignment") {
            return Some((
                "allow.assignment".to_string(),
                "仅设置 shell 环境变量，无外部副作用".to_string(),
            ));
        }
        return None;
    }

    // 可执行路径限制：相对路径或非标准 bin 目录不放行
    let cmd = &argv[0];
    if cmd.contains('/') {
        let path = Path::new(cmd);
        if !path.is_absolute() {
            return None;
        }
        let allowed_dirs = ["/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin", "/opt/homebrew/bin"];
        let parent = path.parent().and_then(|p| p.to_str()).unwrap_or("");
        if !allowed_dirs.contains(&parent) {
            return None;
        }
    }
    let base = command_basename(cmd);

    if base == "cd" || base == "pushd" || base == "popd" {
        if base == "cd" && enabled(disabled, "allow.cd") {
            return Some(("allow.cd".to_string(), "切换目录，无副作用".to_string()));
        }
        return None;
    }

    if enabled(disabled, "allow.git_readonly") {
        if let Some(rule) = git_readonly(argv) {
            return Some((
                rule.to_string(),
                "git 只读子命令，无副作用".to_string(),
            ));
        }
    }

    if base == "command" {
        // command -v/-V 查询
        if argv.len() >= 2 && (argv[1] == "-v" || argv[1] == "-V") {
            return Some(("allow.readonly".to_string(), "查询命令路径，无副作用".to_string()));
        }
        return None;
    }

    if base == "echo" || base == "printf" {
        if enabled(disabled, "allow.echo") {
            // 避免把密钥变量/令牌打印到输出
            if argv[1..].iter().any(|a| secret_env_var_re().is_match(a) || token_literal_re().is_match(a)) {
                return None;
            }
            return Some((
                "allow.echo".to_string(),
                "无害 echo/printf 输出".to_string(),
            ));
        }
        return None;
    }

    if matches!(base, "true" | "false" | ":" | "test" | "[") {
        return Some(("allow.readonly".to_string(), "无副作用 shell 内建/只读命令".to_string()));
    }

    if !READONLY_CMDS.contains(&base) {
        return None;
    }

    // 敏感文件读取不自动放行（交给模型/人工）
    if args_reference_sensitive(argv) {
        return None;
    }

    match base {
        "find" => {
            if !find_is_safe(argv) {
                return None;
            }
        }
        "rg" | "grep" | "egrep" | "fgrep" => {
            for a in &argv[1..] {
                if a == "--pre" || a.starts_with("--pre=") || a == "--pre-glob" || a.starts_with("--pre-glob=") {
                    return None;
                }
            }
        }
        "sort" => {
            for a in &argv[1..] {
                if a == "-o" || a.starts_with("--output") || a == "--compress-program" || a.starts_with("--compress-program=") {
                    return None;
                }
                if a.starts_with("-o") && a.len() > 2 {
                    return None;
                }
            }
        }
        "date" => {
            for a in &argv[1..] {
                if a == "-s" || a.starts_with("--set") || a.starts_with("-s") && a.len() > 2 {
                    return None;
                }
            }
        }
        "file" => {
            for a in &argv[1..] {
                if a == "-C" || a == "--compile" {
                    return None;
                }
            }
        }
        "tree" => {
            for a in &argv[1..] {
                if a == "-o" || a.starts_with("-o") && a.len() > 2 {
                    return None;
                }
            }
        }
        _ => {}
    }

    if enabled(disabled, "allow.readonly") {
        Some((
            "allow.readonly".to_string(),
            format!("只读命令 {} 无副作用", base),
        ))
    } else {
        None
    }
}

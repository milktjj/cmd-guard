//! 内置 Bash 规则集：deny（危险）与 allow（只读/无副作用）。

use crate::decision::Decision;
use crate::lexer::{command_basename, current_git_branch, ParsedCommand, Segment};
use crate::rules::Policy;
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
        "deny.ssh_remote",
        "allow.assignment",
        "allow.cd",
        "allow.echo",
        "allow.readonly",
        "allow.git_readonly",
        "allow.cargo",
        "allow.sed_readonly",
        "allow.awk_readonly",
        "allow.brew_readonly",
        "allow.systemctl_readonly",
        "allow.journalctl",
        "allow.dpkg_readonly",
        "allow.niri",
        "allow.wayvncctl_readonly",
        "allow.x_readonly",
        "allow.docker_readonly",
        "allow.ss",
        "allow.ssh_readonly",
        "allow.rm_tmp",
        "allow.mkdir",
        "allow.orca",
        "allow.git_local_write",
        "allow.sqlite3_readonly",
        "allow.sips_readonly",
        "allow.defaults_read",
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



// ---------------------------------------------------------------------------
// 扩展 allow / ssh 远端规则
// ---------------------------------------------------------------------------

const MAX_SSH_DEPTH: usize = 4;

#[derive(Debug, Clone)]
enum SshEval {
    Allow(String),
    Deny(String, String),
    Undecided,
}

fn ssh_option_key_allowed(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "connecttimeout"
            | "batchmode"
            | "stricthostkeychecking"
            | "userknownhostsfile"
            | "port"
            | "loglevel"
            | "user"
            | "identityfile"
            | "identitiesonly"
            | "serveraliveinterval"
            | "serveralivecountmax"
    )
}

fn validate_ssh_o(opt: &str) -> Result<(), String> {
    let trimmed = opt.trim();
    let Some((key, value)) = trimmed.split_once('=') else {
        return Err(format!("ssh -o 仅允许 Key=Value 白名单配置: {}", opt));
    };
    let key = key.trim();
    if !ssh_option_key_allowed(key) {
        return Err(format!("ssh -o 选项不在白名单: {}", key));
    }
    if key.eq_ignore_ascii_case("identityfile") && is_sensitive_path(value.trim()).is_some() {
        return Err(format!("ssh -o IdentityFile 指向敏感路径: {}", value));
    }
    Ok(())
}

/// 解析 ssh 命令行，返回远端命令文本；任何非白名单选项 / 缺失远端命令 → Err（未决）。
fn parse_ssh_remote(seg: &Segment) -> Result<String, String> {
    let argv = &seg.argv;
    if argv.is_empty() || command_basename(&argv[0]) != "ssh" {
        return Err("不是 ssh 命令".to_string());
    }
    let mut i = 1usize;
    let mut end_opts = false;
    while i < argv.len() {
        let a = &argv[i];
        if end_opts {
            break;
        }
        if a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !a.starts_with('-') || a == "-" {
            break; // destination
        }
        if a.starts_with("--") {
            return Err(format!("不支持的 ssh 长选项: {}", a));
        }
        let chars: Vec<char> = a[1..].chars().collect();
        let mut j = 0usize;
        while j < chars.len() {
            match chars[j] {
                '4' | '6' | 'q' | 'v' | 'n' | 'T' | 't' | 'C' | 'A' | 'a' | 'x' | 'X' | 'Y' => {
                    j += 1;
                }
                'o' => {
                    let rest: String = chars[j + 1..].iter().collect();
                    let val = if !rest.is_empty() {
                        rest
                    } else {
                        i += 1;
                        if i >= argv.len() {
                            return Err("ssh -o 缺少参数".to_string());
                        }
                        argv[i].clone()
                    };
                    validate_ssh_o(&val)?;
                    break;
                }
                'p' => {
                    let rest: String = chars[j + 1..].iter().collect();
                    let val = if !rest.is_empty() {
                        rest
                    } else {
                        i += 1;
                        if i >= argv.len() {
                            return Err("ssh -p 缺少端口".to_string());
                        }
                        argv[i].clone()
                    };
                    let valid_port = !val.is_empty()
                        && val.chars().all(|c| c.is_ascii_digit())
                        && val.parse::<u32>().map(|n| n >= 1 && n <= 65535).unwrap_or(false);
                    if !valid_port {
                        return Err(format!("ssh -p 端口非法: {}", val));
                    }
                    break;
                }
                'l' => {
                    let rest: String = chars[j + 1..].iter().collect();
                    let val = if !rest.is_empty() {
                        rest
                    } else {
                        i += 1;
                        if i >= argv.len() {
                            return Err("ssh -l 缺少用户".to_string());
                        }
                        argv[i].clone()
                    };
                    if val.is_empty() || val.contains(char::is_whitespace) {
                        return Err("ssh -l 用户非法".to_string());
                    }
                    break;
                }
                'i' => {
                    let rest: String = chars[j + 1..].iter().collect();
                    let val = if !rest.is_empty() {
                        rest
                    } else {
                        i += 1;
                        if i >= argv.len() {
                            return Err("ssh -i 缺少身份文件".to_string());
                        }
                        argv[i].clone()
                    };
                    if val.is_empty() || is_sensitive_path(&val).is_some() {
                        return Err(format!("ssh -i 身份文件不允许: {}", val));
                    }
                    break;
                }
                other => {
                    return Err(format!("不支持的 ssh 选项 -{}", other));
                }
            }
        }
        i += 1;
    }
    if i >= argv.len() {
        return Err("ssh 缺少目标主机".to_string());
    }
    let destination = &argv[i];
    if destination.is_empty() || destination.starts_with('-') {
        return Err("ssh 目标主机非法".to_string());
    }
    let remote_args = &argv[i + 1..];
    if remote_args.is_empty() {
        return Err("ssh 未提供远端命令（交互登录不放行）".to_string());
    }
    let remote = remote_args.join(" ");
    if remote.trim().is_empty() {
        return Err("ssh 远端命令为空".to_string());
    }
    Ok(remote)
}

fn ssh_remote_eval(seg: &Segment, cwd: &Path, policy: &Policy, depth: usize) -> SshEval {
    let remote = match parse_ssh_remote(seg) {
        Ok(r) => r,
        Err(_) => return SshEval::Undecided,
    };
    if depth >= MAX_SSH_DEPTH {
        return SshEval::Undecided;
    }
    let parsed = crate::lexer::parse(&remote);
    match crate::rules::evaluate_rules_inner(&parsed, policy, cwd, depth + 1) {
        Ok(ev) => match ev.decision {
            Some(Decision::Allow) => {
                SshEval::Allow(ev.rule.unwrap_or_else(|| "allow".to_string()))
            }
            Some(Decision::Deny) => SshEval::Deny(
                ev.rule.unwrap_or_else(|| "deny".to_string()),
                ev.reason,
            ),
            _ => SshEval::Undecided,
        },
        Err(_) => SshEval::Undecided,
    }
}

fn cargo_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "cargo" {
        return false;
    }
    if argv.len() < 2 {
        return false;
    }
    let sub = argv[1].as_str();
    if !matches!(
        sub,
        "test" | "build" | "check" | "clippy" | "fmt" | "doc" | "metadata" | "version" | "tree"
    ) {
        return false;
    }
    for a in &argv[2..] {
        if a == "--config" || a.starts_with("--config=") || a == "-Z" || a.starts_with("-Z") {
            return false;
        }
    }
    true
}

fn sed_skip_delimited(chars: &[char], i: &mut usize, delim: char) -> bool {
    while *i < chars.len() {
        let c = chars[*i];
        if c == '\\' {
            if *i + 1 >= chars.len() {
                return false;
            }
            *i += 2;
            continue;
        }
        if c == delim {
            *i += 1;
            return true;
        }
        *i += 1;
    }
    false
}

/// 保守判断 sed 脚本只做读/替换输出，不含 w/W/e/r/R（写文件/执行命令/读文件）。
fn sed_script_safe(script: &str) -> bool {
    let chars: Vec<char> = script.chars().collect();
    let n = chars.len();
    let mut i = 0usize;
    while i < n {
        while i < n
            && (chars[i].is_whitespace()
                || matches!(chars[i], ';' | '{' | '}' | ','))
        {
            i += 1;
        }
        if i >= n {
            break;
        }
        if chars[i] == '#' {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        // 地址部分（0-2 个），随后可选 !
        loop {
            while i < n && (chars[i] == ' ' || chars[i] == '\t') {
                i += 1;
            }
            if i >= n {
                return false;
            }
            let c = chars[i];
            if c.is_ascii_digit() {
                while i < n && chars[i].is_ascii_digit() {
                    i += 1;
                }
                if i < n && chars[i] == '~' {
                    i += 1;
                    while i < n && chars[i].is_ascii_digit() {
                        i += 1;
                    }
                }
            } else if c == '$' {
                i += 1;
            } else if c == '/' {
                i += 1;
                if !sed_skip_delimited(&chars, &mut i, '/') {
                    return false;
                }
            } else if c == '\\' {
                if i + 1 >= n {
                    return false;
                }
                let delim = chars[i + 1];
                i += 2;
                if !sed_skip_delimited(&chars, &mut i, delim) {
                    return false;
                }
            } else if c == '+' {
                i += 1;
                while i < n && chars[i].is_ascii_digit() {
                    i += 1;
                }
            } else {
                break;
            }
            while i < n && (chars[i] == ' ' || chars[i] == '\t') {
                i += 1;
            }
            if i < n && chars[i] == ',' {
                i += 1;
                continue;
            }
            if i < n && chars[i] == '!' {
                i += 1;
                while i < n && (chars[i] == ' ' || chars[i] == '\t') {
                    i += 1;
                }
            }
            break;
        }
        if i >= n {
            return false;
        }
        let cmd = chars[i];
        match cmd {
            'w' | 'W' | 'e' | 'r' | 'R' => return false,
            '{' | '}' => {
                i += 1;
            }
            's' | 'y' => {
                i += 1;
                if i >= n {
                    return false;
                }
                let delim = chars[i];
                if delim == '\\' || delim.is_whitespace() {
                    return false;
                }
                i += 1;
                if !sed_skip_delimited(&chars, &mut i, delim) {
                    return false;
                }
                if !sed_skip_delimited(&chars, &mut i, delim) {
                    return false;
                }
                if cmd == 's' {
                    while i < n {
                        let f = chars[i];
                        if f.is_whitespace() || matches!(f, ';' | '}' | '#') {
                            break;
                        }
                        if !matches!(f, 'g' | 'p' | 'i' | 'I' | 'm' | 'M' | '0'..='9') {
                            return false;
                        }
                        i += 1;
                    }
                }
            }
            'a' | 'i' | 'c' => {
                i += 1;
                while i < n && chars[i] != '\n' {
                    i += 1;
                }
            }
            ':' | 'b' | 't' | 'T' => {
                i += 1;
                while i < n
                    && !chars[i].is_whitespace()
                    && !matches!(chars[i], ';' | '}' | '#')
                {
                    i += 1;
                }
            }
            'p' | 'P' | 'd' | 'D' | 'n' | 'N' | 'g' | 'G' | 'h' | 'H' | 'x' | '=' | 'l'
            | 'L' | 'q' | 'Q' | 'z' | 'F' => {
                i += 1;
            }
            _ => return false,
        }
    }
    true
}

fn sed_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "sed" {
        return false;
    }
    let mut explicit_scripts: Vec<String> = Vec::new();
    let mut positionals: Vec<String> = Vec::new();
    let mut saw_help_or_version = false;
    let mut i = 1usize;
    let mut end_opts = false;
    while i < argv.len() {
        let a = &argv[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            let (name, inline_val) = match a.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (a.as_str(), None),
            };
            match name {
                "--in-place" | "--file" => return false,
                "--expression" => {
                    if let Some(v) = inline_val {
                        explicit_scripts.push(v);
                    } else {
                        i += 1;
                        if i >= argv.len() {
                            return false;
                        }
                        explicit_scripts.push(argv[i].clone());
                    }
                }
                "--line-length" => {
                    if inline_val.is_none() {
                        i += 1;
                        if i >= argv.len() {
                            return false;
                        }
                    }
                }
                "--quiet" | "--silent" | "--regexp-extended" | "--separate" | "--unbuffered"
                | "--null-data" | "--posix" | "--debug" | "--sandbox" | "--follow-symlinks"
                | "--help" | "--version" => {
                    if name == "--help" || name == "--version" {
                        saw_help_or_version = true;
                    }
                    if inline_val.is_some() && name != "--help" && name != "--version" {
                        return false;
                    }
                }
                _ => return false,
            }
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0usize;
            while j < chars.len() {
                match chars[j] {
                    'i' | 'f' => return false,
                    'n' | 'E' | 'r' | 's' | 'u' | 'z' => {
                        j += 1;
                    }
                    'e' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        if rest.is_empty() {
                            i += 1;
                            if i >= argv.len() {
                                return false;
                            }
                            explicit_scripts.push(argv[i].clone());
                        } else {
                            explicit_scripts.push(rest);
                        }
                        break;
                    }
                    'l' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        if !rest.is_empty() {
                            if !rest.chars().all(|c| c.is_ascii_digit()) {
                                return false;
                            }
                        } else if i + 1 < argv.len()
                            && !argv[i + 1].is_empty()
                            && argv[i + 1].chars().all(|c| c.is_ascii_digit())
                        {
                            i += 1;
                        }
                        break;
                    }
                    _ => return false,
                }
            }
            i += 1;
            continue;
        }
        positionals.push(a.clone());
        i += 1;
    }
    let scripts: Vec<String> = if !explicit_scripts.is_empty() {
        explicit_scripts
    } else if let Some(first) = positionals.first() {
        vec![first.clone()]
    } else if saw_help_or_version {
        return true;
    } else {
        return false;
    };
    scripts.iter().all(|sc| sed_script_safe(sc))
}

fn awk_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "awk" {
        return false;
    }
    let mut positionals: Vec<String> = Vec::new();
    let mut saw_help_or_version = false;
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--" {
            i += 1;
            while i < argv.len() {
                positionals.push(argv[i].clone());
                i += 1;
            }
            break;
        }
        if a.starts_with("--") {
            let (name, inline_val) = match a.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (a.as_str(), None),
            };
            match name {
                "--file" => return false,
                "--field-separator" | "--assign" => {
                    if inline_val.is_none() {
                        i += 1;
                        if i >= argv.len() {
                            return false;
                        }
                    }
                }
                "--version" | "--help" => {
                    saw_help_or_version = true;
                }
                "--characters-as-bytes" | "--sandbox" | "--posix" | "--traditional" => {
                    if inline_val.is_some() {
                        return false;
                    }
                }
                _ => return false,
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            match chars[0] {
                'F' | 'v' => {
                    let rest: String = chars[1..].iter().collect();
                    if rest.is_empty() {
                        i += 1;
                        if i >= argv.len() {
                            return false;
                        }
                    }
                }
                _ => return false,
            }
            i += 1;
            continue;
        }
        positionals.push(a.clone());
        i += 1;
    }
    if positionals.is_empty() {
        return saw_help_or_version;
    }
    let program = positionals[0].as_str();
    const FORBIDDEN: &[&str] = &[
        "system", "getline", "|", ">", "close", "@load", "@include", "fflush",
    ];
    !FORBIDDEN.iter().any(|f| program.contains(f))
}

fn brew_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "brew" {
        return false;
    }
    if argv.len() < 2 {
        return false;
    }
    matches!(
        argv[1].as_str(),
        "info" | "list" | "search" | "outdated" | "deps" | "config" | "--prefix" | "--version"
    )
}

fn all_digits(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_digit())
}

fn systemctl_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "systemctl" {
        return false;
    }
    let mut subcommand: Option<&str> = None;
    let mut saw_help_or_version = false;
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--no-pager" {
            i += 1;
            continue;
        }
        // status 等只读子命令的常见展示标志
        if matches!(
            a.as_str(),
            "-l" | "--full" | "--plain" | "--all" | "-a" | "--no-legend"
        ) {
            i += 1;
            continue;
        }
        if a == "--version" || a == "--help" || a == "-h" {
            saw_help_or_version = true;
            i += 1;
            continue;
        }
        if a == "-n" || a == "--lines" {
            i += 1;
            if i >= argv.len() || !all_digits(&argv[i]) {
                return false;
            }
            i += 1;
            continue;
        }
        if let Some(v) = a.strip_prefix("--lines=") {
            if !all_digits(v) {
                return false;
            }
            i += 1;
            continue;
        }
        if a.starts_with("-n") && a.len() > 2 {
            if !all_digits(&a[2..]) {
                return false;
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            return false;
        }
        if subcommand.is_none() {
            subcommand = Some(a.as_str());
        }
        i += 1;
    }
    match subcommand {
        Some(sub) => matches!(
            sub,
            "is-active"
                | "is-enabled"
                | "status"
                | "show"
                | "cat"
                | "list-units"
                | "list-unit-files"
                | "list-timers"
        ),
        None => saw_help_or_version,
    }
}

fn ss_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "ss" {
        return false;
    }
    for a in &argv[1..] {
        if !a.starts_with('-') || a.len() < 2 {
            return false;
        }
        for ch in a[1..].chars() {
            if !matches!(ch, 't' | 'n' | 'l' | 'p' | 'a' | 'u' | '4' | '6') {
                return false;
            }
        }
    }
    true
}

// ---------------------------------------------------------------------------
// 新增远程只读诊断工具规则
// ---------------------------------------------------------------------------

fn valid_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn sensitive_var_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "CREDENTIAL",
    ]
    .iter()
    .any(|k| upper.contains(k))
}

/// `export NAME=value ...` / `export NAME ...`：仅赋值，不含副作用。
/// 值里的 `$()` 若未加引号会被词法器拆成独立嵌套段并单独评估；
/// 单引号内的 `$()` 是字面文本，不会执行。这里额外拒绝 `$((`（算术展开
/// 内的命令替换词法器未提取）、重定向/管道字符、密钥字面量与敏感路径。
fn export_assignment_allowed(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "export" {
        return false;
    }
    if argv.len() < 2 {
        return false;
    }
    for a in &argv[1..] {
        if a.starts_with('-') {
            return false;
        }
        let (name, value) = match a.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (a.as_str(), None),
        };
        if !valid_var_name(name) || sensitive_var_name(name) {
            return false;
        }
        if let Some(v) = value {
            if v.chars()
                .any(|c| matches!(c, ';' | '|' | '`' | '<' | '>' | '&' | '\n' | '\r'))
            {
                return false;
            }
            if v.contains("$((") {
                return false;
            }
            if token_literal_re().is_match(v)
                || secret_env_var_re().is_match(v)
                || is_sensitive_path(v).is_some()
            {
                return false;
            }
        }
    }
    true
}

fn journalctl_short_takes_value(ch: char) -> bool {
    matches!(ch, 'u' | 'n' | 'p' | 'o' | 't' | 'c' | 'S' | 'U' | 'g')
}

fn journalctl_short_bool(ch: char) -> bool {
    matches!(ch, 'b' | 'k' | 'r' | 'x' | 'q' | 'a' | 'l' | 'e')
}

fn looks_like_boot_id(s: &str) -> bool {
    let t = s
        .strip_prefix('-')
        .or_else(|| s.strip_prefix('+'))
        .unwrap_or(s);
    if t.is_empty() {
        return false;
    }
    if t.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    t.len() == 32 && t.chars().all(|c| c.is_ascii_hexdigit())
}

/// journalctl 只读查询：拒绝 --file、--vacuum-*、--rotate/--flush/--sync/
/// --setup-keys/--update-catalog/--relinquish-var 等管理操作与 -f/--follow。
fn journalctl_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "journalctl" {
        return false;
    }
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--" {
            // 后续均为日志过滤位置参数
            return true;
        }
        if a.starts_with("--") {
            let (name, inline_val) = match a.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (a.as_str(), None),
            };
            match name {
                "--unit" | "--lines" | "--since" | "--until" | "--priority" | "--output"
                | "--grep" | "--identifier" | "--cursor" | "--after-cursor" => {
                    if inline_val.is_none() {
                        i += 1;
                        if i >= argv.len() {
                            return false;
                        }
                    }
                }
                "--boot" => {
                    if inline_val.is_none()
                        && i + 1 < argv.len()
                        && looks_like_boot_id(&argv[i + 1])
                    {
                        i += 1;
                    }
                }
                "--no-pager" | "--utc" | "--quiet" | "--reverse" | "--dmesg"
                | "--list-boots" | "--show-cursor" | "--no-hostname" | "--no-full" | "--full"
                | "--all" | "--no-legend" => {
                    if inline_val.is_some() {
                        return false;
                    }
                }
                _ => return false,
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0usize;
            while j < chars.len() {
                let ch = chars[j];
                if journalctl_short_takes_value(ch) {
                    let rest: String = chars[j + 1..].iter().collect();
                    if rest.is_empty() {
                        i += 1;
                        if i >= argv.len() {
                            return false;
                        }
                    }
                    break;
                }
                if journalctl_short_bool(ch) {
                    if ch == 'b' {
                        let rest: String = chars[j + 1..].iter().collect();
                        if !rest.is_empty() {
                            if looks_like_boot_id(&rest) {
                                break;
                            }
                            return false;
                        }
                        if i + 1 < argv.len() && looks_like_boot_id(&argv[i + 1]) {
                            i += 1;
                        }
                        break;
                    }
                    j += 1;
                    continue;
                }
                return false;
            }
            i += 1;
            continue;
        }
        // 位置参数：日志过滤字段允许
        i += 1;
    }
    true
}

/// dpkg 只读查询：-l/--list、-s/--status、-L/--listfiles、-S/--search、
/// --get-selections、--print-architecture/--print-foreign-architectures、
/// --compare-versions；-i/-r/-P/--configure/--unpack 等安装/卸载操作一律拒绝。
fn dpkg_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "dpkg" {
        return false;
    }
    if argv.len() < 2 {
        return false;
    }
    let op = argv[1].as_str();
    let rest = &argv[2..];
    match op {
        "-l" | "--list" | "--get-selections" => {
            rest.len() <= 1 && rest.iter().all(|a| !a.starts_with('-') || a == "-")
        }
        "-s" | "--status" | "-L" | "--listfiles" | "-S" | "--search" => {
            !rest.is_empty() && rest.iter().all(|a| !a.starts_with('-') || a == "-")
        }
        "--print-architecture" | "--print-foreign-architectures" | "--version" | "--help" => {
            rest.is_empty()
        }
        "--compare-versions" => {
            rest.len() == 3
                && matches!(rest[1].as_str(), "lt" | "le" | "eq" | "ne" | "ge" | "gt")
        }
        _ => false,
    }
}

/// apt-cache 只读子命令：policy/show/showpkg/depends/rdepends/search/madison/
/// pkgnames/stats；apt-get 不放行（install/remove/update 均写系统）。
fn apt_cache_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "apt-cache" {
        return false;
    }
    const READONLY_SUBS: &[&str] = &[
        "policy",
        "show",
        "showpkg",
        "depends",
        "rdepends",
        "search",
        "madison",
        "pkgnames",
        "stats",
    ];
    const SAFE_FLAGS: &[&str] = &[
        "-a",
        "--all-versions",
        "--no-all-versions",
        "-n",
        "--names-only",
        "--full",
        "-q",
        "--quiet",
        "-i",
        "--installed",
        "--important",
        "--implicit",
        "--pre-depends",
        "--depends",
        "--recommends",
        "--suggests",
        "--conflicts",
        "--replaces",
        "--breaks",
        "--enhances",
        "--recursive",
        "-r",
        "-s",
        "--stats",
        "--no-recommends",
        "--no-suggests",
        "--no-conflicts",
        "--no-breaks",
        "--no-replaces",
        "--no-enhances",
    ];
    let mut sub: Option<&str> = None;
    let mut end_opts = false;
    for a in &argv[1..] {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') {
            if SAFE_FLAGS.contains(&a.as_str()) {
                continue;
            }
            return false;
        }
        if sub.is_none() {
            if !READONLY_SUBS.contains(&a.as_str()) {
                return false;
            }
            sub = Some(a.as_str());
        }
    }
    sub.is_some()
}

/// niri（Wayland 合成器 CLI）只读查询：`niri msg` 的查询子命令、`niri validate`、
/// `niri --version/--help`；`niri msg action ...` 与未列出的子命令不放行。
fn niri_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "niri" {
        return false;
    }
    if argv.len() < 2 {
        return false;
    }
    match argv[1].as_str() {
        "--version" | "-V" | "--help" | "-h" => argv.len() == 2,
        "validate" => argv.len() == 2,
        "msg" => {
            let rest = &argv[2..];
            if rest
                .iter()
                .any(|a| matches!(a.as_str(), "--help" | "-h" | "--version" | "-V"))
            {
                return rest
                    .iter()
                    .all(|a| matches!(a.as_str(), "--help" | "-h" | "--version" | "-V" | "--json" | "-j"));
            }
            let mut idx = 0usize;
            while idx < rest.len() && matches!(rest[idx].as_str(), "--json" | "-j") {
                idx += 1;
            }
            if idx >= rest.len() {
                return false;
            }
            let sub = rest[idx].as_str();
            const QUERY_SUBS: &[&str] = &[
                "outputs",
                "workspaces",
                "workspace",
                "windows",
                "window",
                "overview-state",
                "focused-output",
                "focused-window",
                "pick-window",
            ];
            if !QUERY_SUBS.contains(&sub) {
                return false;
            }
            let mut positionals = 0usize;
            for a in &rest[idx + 1..] {
                if matches!(a.as_str(), "--json" | "-j") {
                    continue;
                }
                if a.starts_with('-') {
                    return false;
                }
                positionals += 1;
                if positionals > 1 || !matches!(sub, "workspace" | "window") {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

/// wayvncctl 只读查询：client-list、output-list（可带 --json/-j）；
/// set-output/output-set/client-disconnect/output-cycle 等写操作一律拒绝。
fn wayvncctl_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "wayvncctl" {
        return false;
    }
    let mut idx = 1usize;
    while idx < argv.len() && matches!(argv[idx].as_str(), "--json" | "-j") {
        idx += 1;
    }
    if idx >= argv.len() {
        return false;
    }
    let sub = argv[idx].as_str();
    let rest = &argv[idx + 1..];
    let only_json = rest.iter().all(|a| matches!(a.as_str(), "--json" | "-j"));
    match sub {
        "--version" | "-V" | "--help" | "-h" | "version" | "help" => only_json,
        "client-list" | "output-list" => only_json,
        _ => false,
    }
}

/// xdotool 只读查询：search/getwindowgeometry/getdisplaygeometry/getwindowfocus/
/// getmouselocation/version/help；写/执行类（key/type/click/mousemove/window* 等）拒。
fn xdotool_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "xdotool" {
        return false;
    }
    let mut i = 1usize;
    while i < argv.len() && argv[i] == "--sync" {
        i += 1;
    }
    if i >= argv.len() {
        return false;
    }
    let sub = argv[i].as_str();
    let args = &argv[i + 1..];
    match sub {
        "version" | "help" => args.is_empty(),
        "getdisplaygeometry" => args.is_empty(),
        "getmouselocation" | "getwindowfocus" => args
            .iter()
            .all(|a| matches!(a.as_str(), "--shell" | "-f" | "-s")),
        "getwindowgeometry" => {
            let mut positionals = 0usize;
            for a in args {
                if matches!(a.as_str(), "--shell" | "-s") {
                    continue;
                }
                if a.starts_with('-') {
                    return false;
                }
                positionals += 1;
            }
            positionals <= 1
        }
        "search" => {
            let mut positionals = 0usize;
            let mut j = 0usize;
            while j < args.len() {
                let a = &args[j];
                if a == "--" {
                    j += 1;
                    while j < args.len() {
                        if args[j].starts_with('-') {
                            return false;
                        }
                        positionals += 1;
                        j += 1;
                    }
                    break;
                }
                if a.starts_with('-') {
                    if matches!(
                        a.as_str(),
                        "--onlyvisible" | "--all" | "--any" | "--sync" | "--shell"
                    ) {
                        j += 1;
                        continue;
                    }
                    if matches!(a.as_str(), "--name" | "--class" | "--classname" | "--role") {
                        if j + 1 >= args.len() {
                            return false;
                        }
                        j += 2;
                        continue;
                    }
                    if matches!(
                        a.as_str(),
                        "--pid" | "--maxdepth" | "--screen" | "--desktop" | "--limit"
                    ) {
                        if j + 1 >= args.len()
                            || !args[j + 1].chars().all(|c| c.is_ascii_digit())
                        {
                            return false;
                        }
                        j += 2;
                        continue;
                    }
                    if let Some((k, v)) = a.split_once('=') {
                        if matches!(k, "--name" | "--class" | "--classname" | "--role")
                            && !v.is_empty()
                        {
                            j += 1;
                            continue;
                        }
                        if matches!(
                            k,
                            "--pid" | "--maxdepth" | "--screen" | "--desktop" | "--limit"
                        ) && !v.is_empty()
                            && v.chars().all(|c| c.is_ascii_digit())
                        {
                            j += 1;
                            continue;
                        }
                    }
                    return false;
                }
                positionals += 1;
                j += 1;
            }
            positionals <= 1
        }
        _ => false,
    }
}

fn xdpyinfo_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "xdpyinfo" {
        return false;
    }
    match argv.len() {
        1 => true,
        3 => {
            argv[1] == "-display"
                && !argv[2].is_empty()
                && !argv[2].starts_with('-')
        }
        _ => false,
    }
}

fn xrandr_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "xrandr" {
        return false;
    }
    argv.len() == 1 || (argv.len() == 2 && matches!(argv[1].as_str(), "--query" | "-q"))
}

/// docker 只读：ps/images/inspect/logs/version/info；run/exec/rm/stop/restart 等拒。
fn docker_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "docker" {
        return false;
    }
    if argv.len() < 2 || argv[1].starts_with('-') {
        return false;
    }
    let sub = argv[1].as_str();
    let args = &argv[2..];
    let dangerous_opt = |a: &str| -> bool {
        matches!(
            a,
            "-H" | "--host"
                | "--context"
                | "-c"
                | "--config"
                | "-D"
                | "--debug"
                | "--log-level"
                | "--tls"
                | "--tlsverify"
                | "--tlscacert"
                | "--tlscert"
                | "--tlskey"
        ) || a.starts_with("--host=")
            || a.starts_with("--context=")
            || a.starts_with("--config=")
            || a.starts_with("--log-level=")
            || a.starts_with("--tlscacert=")
            || a.starts_with("--tlscert=")
            || a.starts_with("--tlskey=")
            || a == "--url"
            || a.starts_with("--url=")
    };
    if args.iter().any(|a| dangerous_opt(a)) {
        return false;
    }
    match sub {
        "ps" | "images" => true,
        "version" | "info" => args.iter().all(|a| a.starts_with('-')),
        "inspect" | "logs" => {
            if sub == "logs"
                && args.iter().any(|a| {
                    a == "-f" || a == "--follow" || a.starts_with("-f=") || a.starts_with("--follow=")
                })
            {
                return false;
            }
            args.iter().any(|a| !a.starts_with('-'))
        }
        _ => false,
    }
}

fn free_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "free" {
        return false;
    }
    for a in &argv[1..] {
        if matches!(
            a.as_str(),
            "-b" | "-k"
                | "-m"
                | "-g"
                | "-h"
                | "-w"
                | "-l"
                | "-t"
                | "-v"
                | "--bytes"
                | "--kibi"
                | "--mebi"
                | "--gibi"
                | "--tebi"
                | "--pebi"
                | "--human"
                | "--wide"
                | "--lohi"
                | "--total"
                | "--version"
                | "--help"
        ) {
            continue;
        }
        if a.starts_with('-')
            && !a.starts_with("--")
            && a.len() > 1
            && a[1..].chars().all(|c| matches!(c, 'b' | 'k' | 'm' | 'g' | 'h' | 'w' | 'l' | 't'))
        {
            continue;
        }
        return false;
    }
    true
}

fn vmstat_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "vmstat" {
        return false;
    }
    for a in &argv[1..] {
        if a.starts_with('-') {
            if !matches!(
                a.as_str(),
                "-a" | "-f"
                    | "-s"
                    | "-d"
                    | "-D"
                    | "-w"
                    | "-W"
                    | "-t"
                    | "-h"
                    | "-V"
                    | "--wide"
                    | "--timestamp"
                    | "--help"
                    | "--version"
            ) {
                return false;
            }
        } else if !a.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    true
}

fn rm_tmp_allowed(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "rm" {
        return false;
    }
    let mut targets: Vec<&str> = Vec::new();
    let mut end_opts = false;
    for a in &argv[1..] {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            if matches!(
                a.as_str(),
                "--force"
                    | "--recursive"
                    | "--verbose"
                    | "--dir"
                    | "--interactive"
                    | "--interactive=once"
                    | "--interactive=always"
                    | "--interactive=never"
                    | "--one-file-system"
                    | "--preserve-root"
            ) {
                continue;
            }
            return false;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            if a[1..]
                .chars()
                .all(|c| matches!(c, 'f' | 'R' | 'r' | 'v' | 'd' | 'i' | 'I'))
            {
                continue;
            }
            return false;
        }
        targets.push(a.as_str());
    }
    if targets.is_empty() {
        return false;
    }
    let prefixes = ["/tmp/", "/private/tmp/", "/var/folders/"];
    for t in targets {
        if t.is_empty()
            || t.chars().any(|c| {
                matches!(
                    c,
                    '*' | '?' | '[' | ']' | '$' | '`' | '\\' | '{' | '}' | '\n' | '\r'
                )
            })
        {
            return false;
        }
        let Some(prefix) = prefixes.iter().find(|p| t.starts_with(*p)) else {
            return false;
        };
        let rest = &t[prefix.len()..];
        if rest.is_empty() || rest.chars().all(|c| c == '/') {
            return false;
        }
        if t.split('/').any(|c| c == ".." || c == ".") {
            return false;
        }
        if is_sensitive_path(t).is_some() {
            return false;
        }
    }
    true
}

fn mkdir_allowed(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "mkdir" {
        return false;
    }
    let mut targets: Vec<&str> = Vec::new();
    let mut end_opts = false;
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            if a.starts_with("--") {
                let (name, inline_val) = match a.split_once('=') {
                    Some((n, v)) => (n, Some(v)),
                    None => (a.as_str(), None),
                };
                match name {
                    "--parents" | "--verbose" => {
                        if inline_val.is_some() {
                            return false;
                        }
                    }
                    "--mode" | "--context" => {
                        if inline_val.is_none() {
                            i += 1;
                            if i >= argv.len() {
                                return false;
                            }
                        }
                    }
                    _ => return false,
                }
                i += 1;
                continue;
            }
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0usize;
            while j < chars.len() {
                match chars[j] {
                    'p' | 'v' => j += 1,
                    'm' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        if rest.is_empty() {
                            i += 1;
                            if i >= argv.len() {
                                return false;
                            }
                        }
                        break;
                    }
                    _ => return false,
                }
            }
            i += 1;
            continue;
        }
        targets.push(a);
        i += 1;
    }
    if targets.is_empty() {
        return false;
    }
    for t in targets {
        let norm = normalize_home(t);
        if norm.is_empty()
            || norm.chars().any(|c| {
                matches!(
                    c,
                    '*' | '?' | '[' | ']' | '$' | '`' | '\\' | '\n' | '\r'
                )
            })
        {
            return false;
        }
        if norm.split('/').any(|c| c == "..") {
            return false;
        }
        if is_sensitive_path(&norm).is_some() {
            return false;
        }
        let allowed = if norm.starts_with('/') {
            ["/tmp/", "/private/tmp/"].iter().any(|p| {
                norm.starts_with(p)
                    && !norm[p.len()..].is_empty()
                    && !norm[p.len()..].chars().all(|c| c == '/')
            })
        } else if norm.starts_with('~') {
            ["~/orca/", "~/.orca/"].iter().any(|p| {
                norm.starts_with(p)
                    && !norm[p.len()..].is_empty()
                    && !norm[p.len()..].chars().all(|c| c == '/')
            })
        } else {
            norm != "." && norm != "./"
        };
        if !allowed {
            return false;
        }
    }
    true
}

fn orca_allowed(argv: &[String]) -> bool {
    !argv.is_empty() && command_basename(&argv[0]) == "orca"
}

fn git_commit_args_safe(args: &[String]) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            return true;
        }
        if a.starts_with("--") {
            let (name, has_eq) = match a.split_once('=') {
                Some((n, _)) => (n, true),
                None => (a.as_str(), false),
            };
            match name {
                "--message" | "--author" | "--date" | "--cleanup" | "--trailer" | "--fixup"
                | "--squash" | "--reuse-message" | "--reedit-message" => {
                    if !has_eq {
                        if i + 1 >= args.len() {
                            return false;
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                "--file" | "--template" | "--pathspec-from-file" => return false,
                "--all" | "--amend" | "--no-edit" | "--edit" | "--quiet" | "--verbose"
                | "--signoff" | "--no-signoff" | "--no-verify" | "--verify" | "--allow-empty"
                | "--allow-empty-message" | "--no-gpg-sign" | "--reset-author" | "--no-status"
                | "--status" | "--short" | "--porcelain" | "--no-post-rewrite" | "--dry-run"
                | "--include" | "--only" | "--help" => {
                    if has_eq {
                        return false;
                    }
                    i += 1;
                }
                _ => return false,
            }
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0usize;
            while j < chars.len() {
                match chars[j] {
                    'a' | 'q' | 'v' | 's' | 'e' | 'n' => j += 1,
                    'm' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        if rest.is_empty() {
                            if i + 1 >= args.len() {
                                return false;
                            }
                            i += 1;
                        }
                        break;
                    }
                    'F' | 't' | 'C' | 'c' | 'S' => return false,
                    _ => return false,
                }
            }
            i += 1;
            continue;
        }
        i += 1;
    }
    true
}

fn git_local_write(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "git" {
        return false;
    }
    let mut i = 1usize;
    loop {
        if i >= argv.len() {
            return false;
        }
        match git_global_skip(argv, &mut i) {
            Some(true) => continue,
            Some(false) => break,
            None => return false,
        }
    }
    if i >= argv.len() {
        return false;
    }
    let sub = argv[i].as_str();
    let args = &argv[i + 1..];
    match sub {
        "add" => true,
        "commit" => git_commit_args_safe(args),
        _ => false,
    }
}

fn sql_statement_readonly(stmt: &str) -> bool {
    let s = stmt.trim();
    if s.is_empty() {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    let starts_kw = |kw: &str| -> bool {
        if let Some(rest) = lower.strip_prefix(kw) {
            rest.is_empty()
                || !rest
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_alphanumeric() || c == '_')
                    .unwrap_or(false)
        } else {
            false
        }
    };
    if starts_kw("select") {
        true
    } else if starts_kw("pragma") {
        !s.contains('=')
    } else {
        false
    }
}

fn sqlite3_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "sqlite3" {
        return false;
    }
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--" {
            i += 1;
            while i < argv.len() {
                positionals.push(argv[i].clone());
                i += 1;
            }
            break;
        }
        if a.starts_with('-') {
            match a.as_str() {
                "-readonly"
                | "--readonly"
                | "-header"
                | "-noheader"
                | "-column"
                | "-csv"
                | "-line"
                | "-list"
                | "-json"
                | "-markdown"
                | "-table"
                | "-quote"
                | "-batch"
                | "-bail"
                | "-echo"
                | "-interactive" => {
                    i += 1;
                    continue;
                }
                "-separator" | "-nullvalue" | "-newline" => {
                    i += 1;
                    if i >= argv.len() {
                        return false;
                    }
                    i += 1;
                    continue;
                }
                "-cmd" | "-init" => return false,
                _ => {
                    if let Some((k, _)) = a.split_once('=') {
                        if matches!(k, "-separator" | "-nullvalue" | "-newline") {
                            i += 1;
                            continue;
                        }
                    }
                    return false;
                }
            }
        }
        positionals.push(a.clone());
        i += 1;
    }
    if positionals.len() < 2 {
        return false;
    }
    let sql = positionals[1..].join(" ");
    if sql.trim().is_empty() {
        return false;
    }
    let lower = sql.to_ascii_lowercase();
    for bad in [
        ".backup", ".restore", ".shell", ".system", ".load", ".output", ".once", ".read",
        ".import", ".open", ".save", ".cd",
    ] {
        if lower.contains(bad) {
            return false;
        }
    }
    for line in sql.lines() {
        if line.trim_start().starts_with('.') {
            return false;
        }
    }
    sql.split(';').all(sql_statement_readonly)
}

fn sips_readonly(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "sips" {
        return false;
    }
    let mut saw_get = false;
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--" {
            break;
        }
        if a == "-g" || a == "--getProperty" {
            i += 1;
            if i >= argv.len() {
                return false;
            }
            saw_get = true;
            i += 1;
            continue;
        }
        if a.starts_with("-g") && a.len() > 2 {
            saw_get = true;
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            return false;
        }
        i += 1;
    }
    saw_get
}

fn defaults_read_only(argv: &[String]) -> bool {
    argv.len() >= 3 && command_basename(&argv[0]) == "defaults" && argv[1] == "read"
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

fn find_exec_deny(
    seg: &Segment,
    cwd: &Path,
    policy: &Policy,
    depth: usize,
) -> Option<(String, String)> {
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
                    if let Some(hit) = segment_deny_inner(sub_seg, cwd, policy, depth) {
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
    policy: &Policy,
    depth: usize,
) -> Option<(String, String)> {
    segment_deny_inner(seg, cwd, policy, depth)
}

fn segment_deny_inner(
    seg: &Segment,
    cwd: &Path,
    policy: &Policy,
    depth: usize,
) -> Option<(String, String)> {
    let disabled = &policy.deny.disabled;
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
        if let Some(hit) = find_exec_deny(seg, cwd, policy, depth) {
            return Some(hit);
        }
    }
    // ssh 远端命令递归判定：远端命中 deny → 本段 deny.ssh_remote（优先于 allow）。
    if enabled(disabled, "deny.ssh_remote")
        && !seg.argv.is_empty()
        && command_basename(&seg.argv[0]) == "ssh"
    {
        if let SshEval::Deny(remote_rule, remote_reason) =
            ssh_remote_eval(seg, cwd, policy, depth)
        {
            return Some((
                "deny.ssh_remote".to_string(),
                format!("远端命令命中 {}: {}", remote_rule, remote_reason),
            ));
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
    "nproc", "arch", "sw_vers", "hostname", "uptime", "ps", "pgrep", "lsof", "lscpu", "lsblk",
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

pub fn segment_allow(
    seg: &Segment,
    cwd: &Path,
    policy: &Policy,
    depth: usize,
) -> Option<(String, String)> {
    let disabled = &policy.allow.disabled;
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

    if base == "orca" {
        if enabled(disabled, "allow.orca") && orca_allowed(argv) {
            return Some((
                "allow.orca".to_string(),
                "orca CLI 命令放行".to_string(),
            ));
        }
        return None;
    }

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

    if enabled(disabled, "allow.git_local_write") && git_local_write(argv) {
        return Some((
            "allow.git_local_write".to_string(),
            "git add/commit 本地写入，无远端副作用".to_string(),
        ));
    }

    if base == "cargo" {
        if enabled(disabled, "allow.cargo") && cargo_readonly(argv) {
            return Some(("allow.cargo".to_string(), "cargo 只读/构建测试子命令".to_string()));
        }
        return None;
    }
    if base == "sed" {
        if enabled(disabled, "allow.sed_readonly") && sed_readonly(argv) {
            return Some(("allow.sed_readonly".to_string(), "sed 只读/替换输出（无 -i/写文件命令）".to_string()));
        }
        return None;
    }
    if base == "awk" {
        if enabled(disabled, "allow.awk_readonly") && awk_readonly(argv) {
            return Some(("allow.awk_readonly".to_string(), "awk 程序不含 system/getline/管道/重定向等".to_string()));
        }
        return None;
    }
    if base == "brew" {
        if enabled(disabled, "allow.brew_readonly") && brew_readonly(argv) {
            return Some(("allow.brew_readonly".to_string(), "brew 只读查询子命令".to_string()));
        }
        return None;
    }
    if base == "systemctl" {
        if enabled(disabled, "allow.systemctl_readonly") && systemctl_readonly(argv) {
            return Some(("allow.systemctl_readonly".to_string(), "systemctl 只读查询子命令".to_string()));
        }
        return None;
    }
    if base == "journalctl" {
        if enabled(disabled, "allow.journalctl") && journalctl_readonly(argv) {
            return Some((
                "allow.journalctl".to_string(),
                "journalctl 只读日志查询（无 --vacuum/--rotate/--flush 等管理操作）".to_string(),
            ));
        }
        return None;
    }
    if base == "dpkg" || base == "apt-cache" {
        let ok = if base == "dpkg" {
            dpkg_readonly(argv)
        } else {
            apt_cache_readonly(argv)
        };
        if enabled(disabled, "allow.dpkg_readonly") && ok {
            return Some((
                "allow.dpkg_readonly".to_string(),
                format!("{} 只读查询子命令", base),
            ));
        }
        return None;
    }
    if base == "niri" {
        if enabled(disabled, "allow.niri") && niri_readonly(argv) {
            return Some((
                "allow.niri".to_string(),
                "niri 只读查询/配置校验（不含 msg action）".to_string(),
            ));
        }
        return None;
    }
    if base == "wayvncctl" {
        if enabled(disabled, "allow.wayvncctl_readonly") && wayvncctl_readonly(argv) {
            return Some((
                "allow.wayvncctl_readonly".to_string(),
                "wayvncctl 只读查询子命令".to_string(),
            ));
        }
        return None;
    }
    if matches!(base, "xdotool" | "xdpyinfo" | "xrandr") {
        let ok = match base {
            "xdotool" => xdotool_readonly(argv),
            "xdpyinfo" => xdpyinfo_readonly(argv),
            _ => xrandr_readonly(argv),
        };
        if enabled(disabled, "allow.x_readonly") && ok {
            return Some((
                "allow.x_readonly".to_string(),
                format!("{} 只读查询", base),
            ));
        }
        return None;
    }
    if base == "docker" {
        if enabled(disabled, "allow.docker_readonly") && docker_readonly(argv) {
            return Some((
                "allow.docker_readonly".to_string(),
                "docker 只读查询子命令".to_string(),
            ));
        }
        return None;
    }
    if base == "free" {
        if enabled(disabled, "allow.readonly") && free_readonly(argv) {
            return Some(("allow.readonly".to_string(), "free 只读内存信息".to_string()));
        }
        return None;
    }
    if base == "vmstat" {
        if enabled(disabled, "allow.readonly") && vmstat_readonly(argv) {
            return Some(("allow.readonly".to_string(), "vmstat 只读系统状态".to_string()));
        }
        return None;
    }
    if base == "ss" {
        if enabled(disabled, "allow.ss") && ss_readonly(argv) {
            return Some(("allow.ss".to_string(), "ss 只读查询参数".to_string()));
        }
        return None;
    }
    if base == "ssh" {
        if enabled(disabled, "allow.ssh_readonly") {
            if let SshEval::Allow(remote_rule) = ssh_remote_eval(seg, cwd, policy, depth) {
                return Some((
                    "allow.ssh_readonly".to_string(),
                    format!("ssh 远端只读命令放行（远端规则: {}）", remote_rule),
                ));
            }
        }
        return None;
    }
    if base == "rm" {
        if enabled(disabled, "allow.rm_tmp") && rm_tmp_allowed(argv) {
            return Some(("allow.rm_tmp".to_string(), "rm 仅清理 /tmp 等临时目录下的明确路径".to_string()));
        }
        return None;
    }
    if base == "mkdir" {
        if enabled(disabled, "allow.mkdir") && mkdir_allowed(argv) {
            return Some(("allow.mkdir".to_string(), "mkdir 目标为相对路径或安全临时/项目目录".to_string()));
        }
        return None;
    }
    if base == "sqlite3" {
        if enabled(disabled, "allow.sqlite3_readonly") && sqlite3_readonly(argv) {
            return Some(("allow.sqlite3_readonly".to_string(), "sqlite3 只读 select/PRAGMA 查询".to_string()));
        }
        return None;
    }
    if base == "sips" {
        if enabled(disabled, "allow.sips_readonly") && sips_readonly(argv) {
            return Some(("allow.sips_readonly".to_string(), "sips -g 只读查询".to_string()));
        }
        return None;
    }
    if base == "defaults" {
        if enabled(disabled, "allow.defaults_read") && defaults_read_only(argv) {
            return Some(("allow.defaults_read".to_string(), "defaults read 只读查询".to_string()));
        }
        return None;
    }

    if base == "command" {
        // command -v/-V 查询
        if argv.len() >= 2 && (argv[1] == "-v" || argv[1] == "-V") {
            return Some(("allow.readonly".to_string(), "查询命令路径，无副作用".to_string()));
        }
        return None;
    }

    if base == "export" {
        if enabled(disabled, "allow.assignment") && export_assignment_allowed(argv) {
            return Some((
                "allow.assignment".to_string(),
                "export 仅设置 shell 环境变量，无外部副作用".to_string(),
            ));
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

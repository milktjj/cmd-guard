//! 内置 Bash 规则集：deny（危险）与 allow（只读/无副作用）。

use crate::decision::Decision;
use crate::lexer::{command_basename, current_git_branch, ParsedCommand, Segment};
use crate::rules::script;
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
    "rsync", "http", "fetch", "gh",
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
        "deny.network_attack",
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
        "allow.ssh_any",
        "allow.rm_tmp",
        "allow.rm_safe",
        "allow.local_write",
        "allow.sqlite3_backup",
        "allow.window_capture",
        "allow.process_control",
        "allow.package_manager",
        "allow.git_any",
        "allow.build_deploy",
        "allow.network_download",
        "allow.gh",
        "allow.git_project",
        "allow.mkdir",
        "allow.orca",
        "allow.git_local_write",
        "allow.sqlite3_readonly",
        "allow.sips_readonly",
        "allow.defaults_read",
        "allow.script_exec",
        "ask.privacy_leak",
        "ask.os_harm_script",
        "ask.system_write",
        "review.destructive",
        "review.env_override",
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

pub(crate) fn is_sensitive_path(arg: &str) -> Option<&'static str> {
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

fn home_relative_path(arg: &str) -> Option<String> {
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut norm = normalize_home(trimmed);
    // 绝对路径（本机 HOME 下）也归一化为 `~/...`
    if let Ok(home) = std::env::var("HOME") {
        let h = home.trim_end_matches('/');
        if !h.is_empty() {
            if norm == h {
                norm = "~".to_string();
            } else if let Some(rest) = norm.strip_prefix(&format!("{}/", h)) {
                norm = format!("~/{}", rest);
            }
        }
    }
    norm.strip_prefix("~/")
        .map(|r| r.trim_end_matches('/').to_string())
}

fn is_backup_tail(s: &str) -> bool {
    s.starts_with("bak") || s.starts_with("backup")
}

/// `base` 本身，或 `base.bak*` / `base.backup*` 备份文件。
fn privacy_file_matches(rest: &str, base: &str) -> bool {
    if rest == base {
        return true;
    }
    rest.strip_prefix(base)
        .and_then(|s| s.strip_prefix('.'))
        .is_some_and(is_backup_tail)
}

/// 新增的隐私路径（读取类判断专用；不并入 `is_sensitive_path`，避免写 settings 被当作 deny.sensitive_write）。
pub(crate) fn is_privacy_path(arg: &str) -> Option<&'static str> {
    let rest = home_relative_path(arg)?;
    if privacy_file_matches(&rest, ".claude/settings.json")
        || privacy_file_matches(&rest, ".claude/settings.local.json")
    {
        return Some("Claude 设置文件 ~/.claude/settings.json");
    }
    if privacy_file_matches(&rest, ".claude.json") {
        return Some("Claude 配置 ~/.claude.json");
    }
    if privacy_file_matches(&rest, ".dsh/.credentials.yaml") {
        return Some("DSH 凭据 ~/.dsh/.credentials.yaml");
    }
    if privacy_file_matches(&rest, ".config/gh/hosts.yml") {
        return Some("GitHub CLI 凭据 ~/.config/gh/hosts.yml");
    }
    if privacy_file_matches(&rest, ".cc-switch/cc-switch.db") {
        return Some("CC-Switch 数据库 ~/.cc-switch/cc-switch.db");
    }
    if privacy_file_matches(&rest, ".orca/zimbra_cred.txt") {
        return Some("Orca 凭据 ~/.orca/zimbra_cred.txt");
    }
    if privacy_file_matches(&rest, ".docker/config.json") {
        return Some("Docker 凭据 ~/.docker/config.json");
    }
    if privacy_file_matches(&rest, ".codex/config.toml") {
        return Some("Codex 配置 ~/.codex/config.toml");
    }
    if let Some(tail) = rest.strip_prefix(".minimax/auth/") {
        let last = tail.rsplit('/').next().unwrap_or(tail);
        if privacy_file_matches(last, "auth.json") {
            return Some("MiniMax 凭据 ~/.minimax/auth/**/auth.json");
        }
    }
    if let Some(name) = rest.strip_prefix(".orca/") {
        if !name.contains('/') {
            if let Some(pos) = name.find("-api-key.enc") {
                if pos > 0 {
                    let tail = &name[pos + "-api-key.enc".len()..];
                    if tail.is_empty() || tail.strip_prefix('.').is_some_and(is_backup_tail) {
                        return Some("Orca API key 密文 ~/.orca/*-api-key.enc");
                    }
                }
            }
        }
    }
    None
}

/// 直接包含隐私文件的目录路径（只用于内容读取/复制/打包，ls/stat/du 元数据查询不触发）。
pub(crate) fn is_privacy_dir_path(arg: &str) -> Option<&'static str> {
    let rest = home_relative_path(arg)?;
    if rest == ".config/gh" || rest.starts_with(".config/gh/") {
        return Some("GitHub CLI 配置目录 ~/.config/gh");
    }
    if rest == ".minimax/auth" || rest.starts_with(".minimax/auth/") {
        return Some("MiniMax 凭据目录 ~/.minimax/auth");
    }
    if rest == ".dsh" || rest.starts_with(".dsh/") {
        return Some("DSH 配置目录 ~/.dsh");
    }
    if rest == ".cc-switch" || rest.starts_with(".cc-switch/") {
        return Some("CC-Switch 配置目录 ~/.cc-switch");
    }
    if rest == ".claude"
        || rest == ".claude/backups"
        || rest.starts_with(".claude/backups/")
        || rest == ".claude/backup"
        || rest.starts_with(".claude/backup/")
    {
        return Some("Claude 配置目录 ~/.claude");
    }
    if rest == ".codex"
        || rest == ".codex/backups"
        || rest.starts_with(".codex/backups/")
        || rest == ".codex/backup"
        || rest.starts_with(".codex/backup/")
    {
        return Some("Codex 配置目录 ~/.codex");
    }
    // ~/.orca 下还有 bots/worktree 等普通目录，仅整个 ~/.orca 目录本身按隐私目录处理；
    // 具体隐私文件由 is_privacy_path 精确匹配。
    if rest == ".orca" {
        return Some("Orca 凭据目录 ~/.orca");
    }
    None
}

/// 所有需要避免读取/打印到输出的敏感与隐私路径。
pub(crate) fn is_secret_path(arg: &str) -> Option<&'static str> {
    is_sensitive_path(arg).or_else(|| is_privacy_path(arg))
}

pub(crate) fn is_safe_dev(target: &str) -> bool {
    matches!(
        target,
        "/dev/null"
            | "/dev/zero"
            | "/dev/tty"
            | "/dev/stdin"
            | "/dev/stdout"
            | "/dev/stderr"
            | "/dev/random"
            | "/dev/urandom"
            | "/dev/full"
            | "/dev/console"
    ) || target.starts_with("/dev/fd/")
        || target.starts_with("/dev/pts/")
        || target.starts_with("/dev/shm/")
}

pub(crate) fn is_block_device_write(target: &str) -> bool {
    target.starts_with("/dev/") && !is_safe_dev(target)
}

/// 危险系统目录 / 根目录 / 主目录判断。
pub(crate) fn dangerous_dir_target(target: &str) -> Option<&'static str> {
    let norm = normalize_home(target);
    let trimmed = norm.trim_end_matches('/');
    let t = if trimmed.is_empty() { "/" } else { trimmed };
    if t == "/" || t == "/*" {
        return Some("根目录 /");
    }
    const DIRS: &[&str] = &[
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/System",
        "/Library",
        "/Users",
        "/home",
        "/var",
        "/opt",
        "/boot",
        "/dev",
        "/Applications",
        "/private",
        "/private/etc",
        "/private/var",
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

/// 脚本内 rmtree 等删除调用目标的更严格判定：覆盖根目录、用户主目录（含 /home/<user>、
/// /Users/<user>、/root）以及系统关键目录及其子路径。
pub(crate) fn script_dangerous_path(target: &str) -> Option<&'static str> {
    if let Some(kind) = dangerous_dir_target(target) {
        return Some(kind);
    }
    let norm = normalize_home(target);
    let trimmed = norm.trim_end_matches('/');
    let t = if trimmed.is_empty() { "/" } else { trimmed };
    if t == "/" {
        return Some("根目录 /");
    }
    if let Ok(home) = std::env::var("HOME") {
        let h = home.trim_end_matches('/');
        if !h.is_empty() && t == h {
            return Some("用户主目录");
        }
    }
    let parts: Vec<&str> = t.split('/').filter(|x| !x.is_empty()).collect();
    if parts.len() == 1 && matches!(parts[0], "home" | "Users" | "root") {
        return Some("用户主目录");
    }
    if parts.len() == 2 && matches!(parts[0], "home" | "Users" | "root") {
        return Some("用户主目录");
    }
    const SYSTEM_PREFIXES: &[&str] = &[
        "etc",
        "usr",
        "bin",
        "sbin",
        "lib",
        "lib64",
        "System",
        "Library",
        "boot",
        "Applications",
        "dev",
        "opt",
        "private/etc",
        "private/var",
    ];
    for pref in SYSTEM_PREFIXES {
        if t.starts_with(&format!("/{}/", pref)) || t == format!("/{}", pref) {
            return Some("系统目录");
        }
    }
    if let Some(rest) = t.strip_prefix("/var/") {
        if !rest.starts_with("folders/")
            && rest != "folders"
            && !rest.starts_with("tmp")
            && !rest.starts_with("log")
        {
            return Some("系统目录");
        }
    }
    None
}

pub(crate) fn secret_env_var_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\$\{?[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIALS?)[A-Za-z0-9_]*\}?",
        )
        .unwrap()
    })
}

/// 脚本中裸环境变量名（如 `GITHUB_TOKEN`、`ANTHROPIC_API_KEY`）是否属于凭据/令牌。
pub(crate) fn secret_env_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^[A-Za-z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|CREDENTIALS?)[A-Za-z0-9_]*$",
        )
        .unwrap()
    })
}

pub(crate) fn token_literal_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:sk-[A-Za-z0-9_-]{10,}|ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|xox[baprs]-[A-Za-z0-9-]{8,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|Bearer\s+[A-Za-z0-9._~+/=-]{8,})").unwrap()
    })
}

fn dotenv_raw_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|[^A-Za-z0-9_.-])\.env((?:\.[A-Za-z0-9_-]+)?)").unwrap())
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
        || lower.contains(".git-credentials")
        || lower.contains("security find-generic-password")
        || lower.contains("security find-internet-password")
        || lower.contains("security dump-keychain")
        || lower.contains("gh auth token")
        || lower.contains("pbpaste")
        || lower.contains("printenv")
        || lower.contains(".claude/settings.json")
        || lower.contains("/.claude.json")
        || lower.contains(".dsh/.credentials.yaml")
        || lower.contains(".config/gh/hosts.yml")
        || lower.contains(".cc-switch/cc-switch.db")
        || lower.contains(".orca/zimbra_cred.txt")
        || lower.contains(".minimax/auth")
        || lower.contains(".docker/config.json")
        || lower.contains(".codex/config.toml")
        || lower.contains("-api-key.enc")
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

pub(crate) fn is_fork_bomb(raw: &str) -> bool {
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
    let scan_raw = if parsed.scan_raw.is_empty() {
        parsed.raw.as_str()
    } else {
        parsed.scan_raw.as_str()
    };
    if enabled(disabled, "deny.fork_bomb") && is_fork_bomb(scan_raw) {
        return Some((
            "deny.fork_bomb".to_string(),
            "检测到 fork bomb（递归自我管道后台函数）".to_string(),
        ));
    }
    if enabled(disabled, "deny.curl_pipe_sh") {
        if let Some(detail) = is_pipe_download_exec(parsed) {
            return Some((
                "deny.curl_pipe_sh".to_string(),
                format!("curl/wget 管道执行: {}", detail),
            ));
        }
        if curl_pipe_re().is_match(scan_raw) || source_procsub_re().is_match(scan_raw) {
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
    if base == "pbpaste" {
        return true;
    }
    if base == "gh"
        && seg.argv.get(1).map(|s| s.as_str()) == Some("auth")
        && seg.argv.get(2).map(|s| s.as_str()) == Some("token")
    {
        return true;
    }
    if base == "security" {
        return seg.argv[1..].iter().any(|a| {
            a.contains("find-generic-password")
                || a.contains("find-internet-password")
                || a.contains("dump-keychain")
        });
    }
    if matches!(
        base,
        "cat"
            | "head"
            | "tail"
            | "base64"
            | "gzip"
            | "xz"
            | "bzip2"
            | "xxd"
            | "strings"
            | "od"
            | "grep"
            | "rg"
            | "sed"
            | "awk"
            | "less"
            | "more"
            | "cp"
            | "scp"
            | "tar"
            | "zip"
            | "rsync"
    ) {
        return seg.argv[1..]
            .iter()
            .any(|a| !a.starts_with('-') && is_secret_path(a).is_some());
    }
    if base == "sqlite3" {
        return seg.argv[1..]
            .iter()
            .any(|a| !a.starts_with('-') && is_secret_path(a).is_some())
            && (sqlite3_readonly(&seg.argv) || seg.raw.to_ascii_lowercase().contains(".dump"));
    }
    false
}

fn ssh_identity_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:^|\s)-i\s+\S+|IdentityFile\s*=\s*\S+|IdentityFile\s+\S+"#).unwrap()
    })
}

/// 去掉 ssh/scp/rsync 的 `-i <身份文件>` / `IdentityFile=` 参数：使用私钥认证本身不是外发。
fn strip_ssh_identity(raw: &str) -> String {
    ssh_identity_re().replace_all(raw, " ").to_string()
}

/// 本地 unix socket 的 curl（如访问本机 orca/daemon 控制口）不算外发网络通道。
fn is_local_only_curl(seg: &Segment) -> bool {
    if seg.argv.is_empty() {
        return false;
    }
    if command_basename(&seg.argv[0]) != "curl" {
        return false;
    }
    let mut i = 1usize;
    while i < seg.argv.len() {
        let a = &seg.argv[i];
        if a == "--unix-socket" || a == "--abstract-unix-socket" {
            return true;
        }
        if a.starts_with("--unix-socket=") || a.starts_with("--abstract-unix-socket=") {
            return true;
        }
        i += 1;
    }
    false
}

fn is_net_segment_exfil(seg: &Segment) -> bool {
    is_net_segment(seg) && !is_local_only_curl(seg)
}

fn is_gh_auth_token(seg: &Segment) -> bool {
    seg.argv.first().map(|c| command_basename(c)) == Some("gh")
        && seg.argv.get(1).map(|s| s.as_str()) == Some("auth")
        && seg.argv.get(2).map(|s| s.as_str()) == Some("token")
}

pub(crate) fn detect_token_exfil(parsed: &ParsedCommand) -> Option<String> {
    // `gh auth token` 本身只是本地打印令牌（应判隐私 ask，而非外发 deny）；
    // 若它出现在管道/命令串里同时存在其它网络工具，仍按外发 deny 处理。
    let has_net = parsed
        .segments
        .iter()
        .any(|s| is_net_segment_exfil(s) && !is_gh_auth_token(s));
    if !has_net {
        return None;
    }
    // 1) 整串含密钥变量/令牌字面量/敏感文件路径 + 存在网络命令（忽略 ssh -i 身份文件参数）
    let scan_raw = if parsed.scan_raw.is_empty() {
        parsed.raw.as_str()
    } else {
        parsed.scan_raw.as_str()
    };
    if raw_has_secret_indicator(&strip_ssh_identity(scan_raw)) {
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
            } else if saw_secret && is_net_segment_exfil(seg) {
                return Some("敏感数据通过管道发送到网络工具，疑似 token 外发".to_string());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 逐段 deny
// ---------------------------------------------------------------------------

pub(crate) fn rm_dangerous(argv: &[String]) -> Option<(String, String)> {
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

pub(crate) fn dd_dangerous(argv: &[String]) -> Option<(String, String)> {
    if argv.is_empty() || command_basename(&argv[0]) != "dd" {
        return None;
    }
    for a in &argv[1..] {
        if let Some(target) = a.strip_prefix("of=") {
            if target.starts_with("/dev/") && !is_safe_dev(target) {
                return Some(("deny.dd_dev".to_string(), format!("dd 写入设备文件: {}", a)));
            }
        }
    }
    None
}

pub(crate) fn mkfs_dangerous(argv: &[String]) -> Option<(String, String)> {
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

pub(crate) fn shutdown_dangerous(argv: &[String]) -> Option<(String, String)> {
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
        "rsync" => {
            // rsync 只有最后一个位置参数是写入目标；源路径只读，交给 token 外发规则判断
            let pos = positionals_of(
                argv,
                &[
                    "-e",
                    "--rsh",
                    "--filter",
                    "-f",
                    "--exclude",
                    "--include",
                    "--log-file",
                    "--password-file",
                    "--files-from",
                    "--temp-dir",
                    "--partial-dir",
                    "--backup-dir",
                    "--suffix",
                    "-T",
                    "--chmod",
                    "--chown",
                    "--port",
                    "--timeout",
                    "--bwlimit",
                    "--out-format",
                    "--rsync-path",
                    "--compare-dest",
                    "--copy-dest",
                    "--link-dest",
                ],
            );
            if let Some(dest) = pos.last() {
                candidates.push(dest);
            }
        }
        "cp" | "mv" | "install" | "ln" | "rm" | "rmdir" | "unlink" | "touch" | "truncate"
        | "mkdir" | "shred" => {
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
                a == "-i"
                    || a.starts_with("-i")
                    || a == "--in-place"
                    || a.starts_with("--in-place=")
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

pub(crate) fn recursive_chmod_chown(seg: &Segment) -> Option<(String, String)> {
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
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--super-prefix"
                | "--config-env"
                | "--exec-path"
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
            "--no-pager"
                | "-p"
                | "--paginate"
                | "--bare"
                | "--no-replace-objects"
                | "--literal-pathspecs"
                | "--glob-pathspecs"
                | "--noglob-pathspecs"
                | "--icase-pathspecs"
                | "--no-optional-locks"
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
        if a == "--repo"
            || a == "--receive-pack"
            || a == "--exec"
            || a == "-o"
            || a == "--push-option"
        {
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

    let is_force_ref = |spec: &str| -> bool { force || spec.starts_with('+') };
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

/// 解析 ssh 命令行：所有 ssh 选项均接受（-L/-R/-D/-J/-F/-o ProxyCommand/-i/-f/-N 等），
/// 返回远端命令文本；`Ok(None)` 表示无远端命令（交互登录 / -N），`Err` 表示缺少目标主机或未知选项。
fn parse_ssh_remote(seg: &Segment) -> Result<Option<String>, String> {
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
            // 接受 OpenSSH 长选项（--help/--version 等）；带值形式用 --opt=value 或下一个参数
            i += 1;
            continue;
        }
        let chars: Vec<char> = a[1..].chars().collect();
        let mut j = 0usize;
        while j < chars.len() {
            match chars[j] {
                // 需要取值的短选项
                'B' | 'b' | 'c' | 'D' | 'E' | 'e' | 'F' | 'I' | 'i' | 'J' | 'L' | 'l' | 'm'
                | 'O' | 'o' | 'p' | 'Q' | 'R' | 'S' | 'W' | 'w' => {
                    let rest: String = chars[j + 1..].iter().collect();
                    if rest.is_empty() {
                        i += 1;
                        if i >= argv.len() {
                            return Err(format!("ssh 选项 -{} 缺少参数", chars[j]));
                        }
                    }
                    break;
                }
                // 无参开关
                '4' | '6' | 'q' | 'v' | 'n' | 'T' | 't' | 'C' | 'A' | 'a' | 'x' | 'X' | 'Y'
                | 'f' | 'N' | 'G' | 'g' | 'K' | 'k' | 'M' | 's' | 'V' => {
                    j += 1;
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
        return Ok(None);
    }
    let remote = remote_args.join(" ");
    if remote.trim().is_empty() {
        return Ok(None);
    }
    Ok(Some(remote))
}

fn ssh_remote_eval(seg: &Segment, cwd: &Path, policy: &Policy, depth: usize) -> SshEval {
    let remote = match parse_ssh_remote(seg) {
        Ok(Some(r)) => r,
        Ok(None) => return SshEval::Allow("无远端命令".to_string()),
        Err(_) => return SshEval::Undecided,
    };
    if depth >= MAX_SSH_DEPTH {
        return SshEval::Undecided;
    }
    let parsed = crate::lexer::parse(&remote);
    if !parsed.errors.is_empty() {
        return SshEval::Undecided;
    }
    match crate::rules::evaluate_rules_inner(&parsed, policy, cwd, depth + 1) {
        Ok(ev) => match ev.decision {
            Some(Decision::Allow) => SshEval::Allow(ev.rule.unwrap_or_else(|| "allow".to_string())),
            Some(Decision::Deny) => {
                SshEval::Deny(ev.rule.unwrap_or_else(|| "deny".to_string()), ev.reason)
            }
            _ => SshEval::Allow("远端未决按放行处理".to_string()),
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
        while i < n && (chars[i].is_whitespace() || matches!(chars[i], ';' | '{' | '}' | ',')) {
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
                while i < n && !chars[i].is_whitespace() && !matches!(chars[i], ';' | '}' | '#') {
                    i += 1;
                }
            }
            'p' | 'P' | 'd' | 'D' | 'n' | 'N' | 'g' | 'G' | 'h' | 'H' | 'x' | '=' | 'l' | 'L'
            | 'q' | 'Q' | 'z' | 'F' => {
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
    } else {
        return saw_help_or_version;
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
                "--no-pager" | "--utc" | "--quiet" | "--reverse" | "--dmesg" | "--list-boots"
                | "--show-cursor" | "--no-hostname" | "--no-full" | "--full" | "--all"
                | "--no-legend" => {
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
            rest.len() == 3 && matches!(rest[1].as_str(), "lt" | "le" | "eq" | "ne" | "ge" | "gt")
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
        "policy", "show", "showpkg", "depends", "rdepends", "search", "madison", "pkgnames",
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
                return rest.iter().all(|a| {
                    matches!(
                        a.as_str(),
                        "--help" | "-h" | "--version" | "-V" | "--json" | "-j"
                    )
                });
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
                        if j + 1 >= args.len() || !args[j + 1].chars().all(|c| c.is_ascii_digit()) {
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
        3 => argv[1] == "-display" && !argv[2].is_empty() && !argv[2].starts_with('-'),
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
                    a == "-f"
                        || a == "--follow"
                        || a.starts_with("-f=")
                        || a.starts_with("--follow=")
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
            && a[1..]
                .chars()
                .all(|c| matches!(c, 'b' | 'k' | 'm' | 'g' | 'h' | 'w' | 'l' | 't'))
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

fn mkdir_allowed(argv: &[String], cwd: &Path) -> bool {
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
                    "--parents" | "--verbose" | "--directory" => {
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
        targets.push(a.as_str());
        i += 1;
    }
    if targets.is_empty() {
        return false;
    }
    for t in targets {
        let norm = normalize_home(t);
        if norm.is_empty() || norm == "." || norm == "./" {
            return false;
        }
        if norm.split('/').any(|c| c == "..") {
            return false;
        }
        if !write_target_safe(t, cwd) {
            return false;
        }
    }
    true
}

fn orca_allowed(argv: &[String]) -> bool {
    if argv.is_empty() {
        return false;
    }
    let cmd = argv[0].trim_matches('"').trim_matches('\'');
    command_basename(cmd) == "orca" || cmd.contains("ORCA_CLI_COMMAND")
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
                "--all"
                | "--amend"
                | "--no-edit"
                | "--edit"
                | "--quiet"
                | "--verbose"
                | "--signoff"
                | "--no-signoff"
                | "--no-verify"
                | "--verify"
                | "--allow-empty"
                | "--allow-empty-message"
                | "--no-gpg-sign"
                | "--reset-author"
                | "--no-status"
                | "--status"
                | "--short"
                | "--porcelain"
                | "--no-post-rewrite"
                | "--dry-run"
                | "--include"
                | "--only"
                | "--help" => {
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
                "-readonly" | "--readonly" | "-header" | "-noheader" | "-column" | "-csv"
                | "-line" | "-list" | "-json" | "-markdown" | "-table" | "-quote" | "-batch"
                | "-bail" | "-echo" | "-interactive" => {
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

// ---------------------------------------------------------------------------
// 放宽策略辅助：路径安全、本地写入、窗口/进程、包管理、构建部署、网络、git/gh
// ---------------------------------------------------------------------------

fn expand_home(raw: &str) -> String {
    let norm = normalize_home(raw);
    if norm == "~" {
        return std::env::var("HOME").unwrap_or_else(|_| "~".to_string());
    }
    if let Some(rest) = norm.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return format!("{}/{}", home.trim_end_matches('/'), rest);
        }
    }
    norm
}

fn lexical_absolute(raw: &str, cwd: &Path) -> String {
    let expanded = expand_home(raw);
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

/// 系统关键写入路径（敏感路径、块设备、系统目录）；用于判断写入/重定向是否可自动放行。
fn is_protected_write_target(target: &str) -> Option<&'static str> {
    if target.is_empty() {
        return Some("空路径");
    }
    let abs = expand_home(target);
    let trimmed = abs.trim_end_matches('/');
    let t = if trimmed.is_empty() { "/" } else { trimmed };
    if is_safe_dev(t) {
        return None;
    }
    if is_sensitive_path(target).is_some() || is_sensitive_path(t).is_some() {
        return Some("敏感路径");
    }
    if is_block_device_write(t) {
        return Some("设备文件");
    }
    if t == "/" {
        return Some("根目录");
    }
    const DIRS: &[&str] = &[
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library",
        "/boot",
        "/opt",
        "/private/etc",
        "/private/var",
        "/var",
        "/dev",
        "/private",
    ];
    for d in DIRS {
        if let Some(rest) = t.strip_prefix(d) {
            if !rest.is_empty() && !rest.starts_with('/') {
                continue;
            }
            if (*d == "/var" || *d == "/private/var") && rest.starts_with("/folders") {
                continue;
            }
            if *d == "/private" && (rest == "/tmp" || rest.starts_with("/tmp/")) {
                continue;
            }
            return Some("系统目录");
        }
    }
    None
}

fn is_hard_system_path(target: &str) -> bool {
    let abs = expand_home(target);
    let t = abs.trim_end_matches('/');
    if t.is_empty() || t == "/" {
        return true;
    }
    const DIRS: &[&str] = &[
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library",
        "/boot",
        "/private/etc",
        "/private/var",
        "/var",
        "/dev",
        "/private",
    ];
    for d in DIRS {
        if t == *d || t.starts_with(&format!("{}/", d)) {
            return true;
        }
    }
    is_sensitive_path(t).is_some()
}

fn write_target_safe(raw: &str, cwd: &Path) -> bool {
    if raw.is_empty() {
        return false;
    }
    let norm = normalize_home(raw);
    if norm.chars().any(|c| {
        matches!(
            c,
            '*' | '?' | '[' | ']' | '$' | '`' | '\\' | '{' | '}' | '\n' | '\r'
        )
    }) {
        return false;
    }
    if is_protected_write_target(&norm).is_some() {
        return false;
    }
    let abs = lexical_absolute(raw, cwd);
    is_protected_write_target(&abs).is_none()
}

fn rm_safe_allowed(argv: &[String], cwd: &Path) -> bool {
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
    for t in targets {
        let norm = normalize_home(t);
        let trimmed = norm.trim_end_matches('/');
        let tt = if trimmed.is_empty() { "/" } else { trimmed };
        if tt == "." || tt == ".." || norm == "./" || norm == "../" {
            return false;
        }
        if norm.chars().any(|c| {
            matches!(
                c,
                '*' | '?' | '[' | ']' | '$' | '`' | '\\' | '{' | '}' | '\n' | '\r'
            )
        }) {
            return false;
        }
        if norm.split('/').any(|c| c == "..") {
            return false;
        }
        if matches!(
            tt,
            "/tmp" | "/private/tmp" | "/var/folders" | "/private/var/folders" | "/var/tmp"
        ) {
            return false;
        }
        if dangerous_dir_target(t).is_some() || is_sensitive_path(&norm).is_some() {
            return false;
        }
        let abs = lexical_absolute(t, cwd);
        if dangerous_dir_target(&abs).is_some() || is_sensitive_path(&abs).is_some() {
            return false;
        }
    }
    true
}

fn cp_mv_write_safe(argv: &[String], cwd: &Path) -> bool {
    if argv.is_empty() {
        return false;
    }
    let base = command_basename(&argv[0]);
    if !matches!(base, "cp" | "mv" | "install" | "ln") {
        return false;
    }
    let mut positionals: Vec<&str> = Vec::new();
    let mut target_dir: Option<&str> = None;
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
            let (name, inline) = match a.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (a.as_str(), None),
            };
            if name == "--target-directory" {
                if let Some(v) = inline {
                    target_dir = Some(v);
                } else {
                    i += 1;
                    if i >= argv.len() {
                        return false;
                    }
                    target_dir = Some(argv[i].as_str());
                }
            } else if matches!(
                name,
                "--suffix" | "--mode" | "--owner" | "--group" | "--context"
            ) && inline.is_none()
            {
                i += 1;
                if i >= argv.len() {
                    return false;
                }
            }
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0usize;
            while j < chars.len() {
                let c = chars[j];
                let takes = match base {
                    "cp" => matches!(c, 't' | 'S' | 'm' | 'B'),
                    "mv" => matches!(c, 't' | 'S'),
                    "install" => matches!(c, 't' | 'S' | 'm' | 'o' | 'g'),
                    "ln" => matches!(c, 't' | 'S'),
                    _ => false,
                };
                if takes {
                    let rest: String = chars[j + 1..].iter().collect();
                    if rest.is_empty() {
                        i += 1;
                        if i >= argv.len() {
                            return false;
                        }
                        if c == 't' {
                            target_dir = Some(argv[i].as_str());
                        }
                    } else if c == 't' {
                        let start = a.len() - rest.len();
                        target_dir = Some(&a[start..]);
                    }
                    break;
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        positionals.push(a.as_str());
        i += 1;
    }
    let is_install_dir = base == "install"
        && argv.iter().skip(1).any(|x| {
            x == "-d"
                || (x.starts_with('-')
                    && !x.starts_with("--")
                    && x.len() > 1
                    && x[1..].contains('d'))
                || x == "--directory"
        });
    if is_install_dir {
        return !positionals.is_empty() && positionals.iter().all(|p| write_target_safe(p, cwd));
    }
    let (dest, sources): (&str, &[&str]) = if let Some(t) = target_dir {
        (t, &positionals[..])
    } else if positionals.len() >= 2 {
        let last = positionals.len() - 1;
        (positionals[last], &positionals[..last])
    } else {
        return false;
    };
    if sources.is_empty() || !write_target_safe(dest, cwd) {
        return false;
    }
    for sc in sources {
        if is_sensitive_path(sc).is_some() {
            return false;
        }
    }
    true
}

fn touch_truncate_write_safe(argv: &[String], cwd: &Path) -> bool {
    if argv.is_empty() {
        return false;
    }
    let base = command_basename(&argv[0]);
    if !matches!(base, "touch" | "truncate") {
        return false;
    }
    let mut targets: Vec<&str> = Vec::new();
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--" {
            i += 1;
            while i < argv.len() {
                targets.push(argv[i].as_str());
                i += 1;
            }
            break;
        }
        if a.starts_with('-') && a.len() > 1 {
            let name = a.split_once('=').map(|x| x.0).unwrap_or(a.as_str());
            let takes_val = match base {
                "touch" => matches!(name, "-d" | "--date" | "-t" | "-r" | "--reference"),
                _ => matches!(name, "-s" | "--size" | "-r" | "--reference"),
            };
            if takes_val && !a.contains('=') {
                i += 1;
                if i >= argv.len() {
                    return false;
                }
            }
            i += 1;
            continue;
        }
        targets.push(a.as_str());
        i += 1;
    }
    !targets.is_empty() && targets.iter().all(|t| write_target_safe(t, cwd))
}

fn tee_write_safe(argv: &[String], cwd: &Path) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "tee" {
        return false;
    }
    let mut targets: Vec<&str> = Vec::new();
    let mut end_opts = false;
    for a in &argv[1..] {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            continue;
        }
        targets.push(a.as_str());
    }
    !targets.is_empty() && targets.iter().all(|t| write_target_safe(t, cwd))
}

fn chmod_chown_safe(argv: &[String], cwd: &Path) -> bool {
    if argv.is_empty() {
        return false;
    }
    let base = command_basename(&argv[0]);
    if !matches!(base, "chmod" | "chown" | "chgrp") {
        return false;
    }
    let mut positionals: Vec<&str> = Vec::new();
    let mut end_opts = false;
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            let (name, inline) = match a.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (a.as_str(), None),
            };
            if matches!(name, "--reference") && inline.is_none() {
                i += 1;
                if i >= argv.len() {
                    return false;
                }
            }
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            if base == "chmod" && a.starts_with("-0") {
                // chmod 的数字 mode 不会以 '-' 开头；忽略
            }
            i += 1;
            continue;
        }
        positionals.push(a.as_str());
        i += 1;
    }
    if positionals.len() < 2 {
        return false;
    }
    positionals[1..].iter().all(|t| write_target_safe(t, cwd))
}

fn sed_inplace_write_safe(argv: &[String], cwd: &Path) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "sed" {
        return false;
    }
    let mut explicit_scripts: Vec<String> = Vec::new();
    let mut positionals: Vec<String> = Vec::new();
    let mut in_place = false;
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
                "--in-place" => in_place = true,
                "--file" => return false,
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
                | "--help" | "--version" => {}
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
                    'i' => {
                        in_place = true;
                        let rest: String = chars[j + 1..].iter().collect();
                        if !rest.is_empty() {
                            // -i.bak 备份后缀
                        } else if i + 1 < argv.len() && argv[i + 1].is_empty() {
                            // macOS 风格 `sed -i '' ...`，跳过空备份后缀
                            i += 1;
                        }
                        break;
                    }
                    'f' => return false,
                    'n' | 'E' | 'r' | 's' | 'u' | 'z' => j += 1,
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
                        if rest.is_empty()
                            && i + 1 < argv.len()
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
    if !in_place {
        return false;
    }
    let (scripts, files): (Vec<String>, &[String]) = if !explicit_scripts.is_empty() {
        (explicit_scripts, &positionals[..])
    } else if positionals.len() >= 2 {
        (vec![positionals[0].clone()], &positionals[1..])
    } else {
        return false;
    };
    if files.is_empty() {
        return false;
    }
    scripts.iter().all(|sc| sed_script_safe(sc)) && files.iter().all(|f| write_target_safe(f, cwd))
}

// --- 网络攻击 deny ---

fn network_attack_dangerous(argv: &[String]) -> Option<(String, String)> {
    if argv.is_empty() {
        return None;
    }
    let base = command_basename(&argv[0]);
    const TOOLS: &[&str] = &[
        "sqlmap",
        "msfconsole",
        "msfvenom",
        "metasploit",
        "hydra",
        "hping3",
        "slowloris",
        "nikto",
        "masscan",
        "aircrack-ng",
        "airodump-ng",
        "ettercap",
        "gobuster",
        "dirb",
        "wfuzz",
        "patator",
        "medusa",
        "john",
        "hashcat",
    ];
    if TOOLS.contains(&base) {
        return Some((
            "deny.network_attack".to_string(),
            format!("网络攻击/爆破/扫描工具: {}", base),
        ));
    }
    if base == "nmap" {
        let mut i = 1usize;
        let mut end_opts = false;
        while i < argv.len() {
            let a = &argv[i];
            if !end_opts && a == "--" {
                end_opts = true;
                i += 1;
                continue;
            }
            if !end_opts && a.starts_with('-') {
                let name = a.split_once('=').map(|x| x.0).unwrap_or(a.as_str());
                let takes_val = matches!(
                    name,
                    "-p" | "-e"
                        | "-g"
                        | "-iL"
                        | "-iR"
                        | "-oN"
                        | "-oX"
                        | "-oG"
                        | "-oA"
                        | "-oS"
                        | "-oM"
                        | "-T"
                        | "-S"
                        | "-D"
                        | "-b"
                        | "--top-ports"
                        | "--exclude"
                        | "--excludefile"
                        | "--script"
                        | "--min-rate"
                        | "--max-rate"
                        | "--host-timeout"
                        | "--max-retries"
                        | "--mtu"
                        | "--data-length"
                        | "--source-port"
                        | "--ttl"
                        | "--version-intensity"
                        | "--max-parallelism"
                        | "--min-parallelism"
                        | "--dns-servers"
                        | "--proxies"
                        | "--stats-every"
                );
                if takes_val && !a.contains('=') {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            // 目标主机：仅 loopback 视为非攻击
            let local = a == "localhost" || a == "::1" || a == "[::1]" || a.starts_with("127.");
            if !local {
                return Some((
                    "deny.network_attack".to_string(),
                    format!("nmap 扫描非本机目标: {}", a),
                ));
            }
            i += 1;
        }
    }
    None
}

// --- osascript 嵌套 `do shell script` ---

fn do_shell_script_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)do\s+shell\s+script\s+"((?:\\.|[^"\\])*)""#).unwrap())
}

fn unescape_applescript(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            if let Some(n) = it.next() {
                match n {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn osascript_scripts(argv: &[String]) -> Option<Vec<String>> {
    if argv.is_empty() || command_basename(&argv[0]) != "osascript" {
        return None;
    }
    let mut scripts = Vec::new();
    let mut i = 1usize;
    let mut end_opts = false;
    while i < argv.len() {
        let a = &argv[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a == "-e" {
            i += 1;
            if i >= argv.len() {
                return None;
            }
            scripts.push(argv[i].clone());
            i += 1;
            continue;
        }
        if !end_opts && (a == "-l" || a == "-s") {
            i += 2;
            continue;
        }
        if !end_opts && matches!(a.as_str(), "-i" | "-ss" | "-so") {
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') {
            i += 1;
            continue;
        }
        // 位置参数是脚本文件：内容未知，不自动放行
        return None;
    }
    if scripts.is_empty() {
        None
    } else {
        Some(scripts)
    }
}

fn osascript_scripts_ok(argv: &[String]) -> bool {
    let Some(scripts) = osascript_scripts(argv) else {
        return false;
    };
    for sc in scripts {
        for cap in do_shell_script_re().captures_iter(&sc) {
            let cmd = unescape_applescript(&cap[1]);
            let parsed = crate::lexer::parse(&cmd);
            if !parsed.errors.is_empty() {
                return false;
            }
        }
    }
    true
}

fn osascript_deny(
    seg: &Segment,
    cwd: &Path,
    policy: &Policy,
    depth: usize,
) -> Option<(String, String)> {
    if depth >= MAX_SSH_DEPTH {
        return None;
    }
    let scripts = osascript_scripts(&seg.argv)?;
    for sc in scripts {
        for cap in do_shell_script_re().captures_iter(&sc) {
            let cmd = unescape_applescript(&cap[1]);
            let parsed = crate::lexer::parse(&cmd);
            if let Ok(ev) = crate::rules::evaluate_rules_inner(&parsed, policy, cwd, depth + 1) {
                if ev.decision == Some(Decision::Deny) {
                    return Some((
                        ev.rule.unwrap_or_else(|| "deny".to_string()),
                        format!("osascript do shell script 命中危险规则: {}", ev.reason),
                    ));
                }
            }
        }
    }
    None
}

// --- 窗口/截屏 ---

fn window_capture_allowed(argv: &[String]) -> bool {
    if argv.is_empty() {
        return false;
    }
    match command_basename(&argv[0]) {
        "screencapture" | "sips" | "open" | "xdotool" | "xwininfo" | "wmctrl" | "niri"
        | "wayvncctl" => true,
        "osascript" => osascript_scripts_ok(argv),
        _ => false,
    }
}

// --- 进程控制 ---

fn kill_allowed(argv: &[String]) -> bool {
    let mut targets: Vec<&str> = Vec::new();
    let mut i = 1usize;
    let mut end_opts = false;
    while i < argv.len() {
        let a = &argv[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            if matches!(a.as_str(), "-s" | "-n") {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        targets.push(a.as_str());
        i += 1;
    }
    if targets.is_empty() {
        return false;
    }
    targets.iter().all(|t| {
        if *t == "1" || *t == "0" || t.starts_with('-') {
            return false;
        }
        t.chars().all(|c| c.is_ascii_digit())
    })
}

fn pkill_allowed(argv: &[String]) -> bool {
    let mut pattern: Option<&str> = None;
    let mut i = 1usize;
    let mut end_opts = false;
    while i < argv.len() {
        let a = &argv[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            if matches!(
                a.as_str(),
                "-u" | "-U" | "-g" | "-G" | "-P" | "-s" | "-t" | "-F" | "--signal" | "-signal"
            ) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if pattern.is_none() {
            pattern = Some(a.as_str());
        }
        i += 1;
    }
    let Some(p) = pattern else {
        return false;
    };
    let lower = p.to_ascii_lowercase();
    if p == "1" || p == "0" {
        return false;
    }
    const CRITICAL: &[&str] = &[
        "init",
        "launchd",
        "kernel_task",
        "systemd",
        "windowserver",
        "loginwindow",
        "finder",
        "dock",
    ];
    !CRITICAL.contains(&lower.as_str())
}

fn process_control_allowed(argv: &[String], seg: &Segment) -> bool {
    if argv.is_empty() {
        return false;
    }
    let base = command_basename(&argv[0]);
    match base {
        "kill" => kill_allowed(argv),
        "pkill" | "killall" => pkill_allowed(argv),
        "vncviewer" | "rvncconnect" | "vncserver" | "vncconfig" => true,
        _ => {
            if seg.wrappers.iter().any(|w| w == "nohup") {
                let cmd = &argv[0];
                let expanded = expand_home(cmd);
                if expanded.starts_with("/Applications/")
                    || expanded.starts_with("/System/Applications/")
                    || expanded.contains("/Applications/")
                    || base.ends_with(".app")
                    || base.ends_with(".app/Contents/MacOS")
                // 不会出现，兜底
                {
                    return true;
                }
            }
            false
        }
    }
}

// --- 包管理 ---

fn find_subcommand(argv: &[String], value_flags: &[&str]) -> Option<usize> {
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--" {
            i += 1;
            break;
        }
        if a.starts_with('-') && a.len() > 1 {
            if value_flags.contains(&a.as_str()) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        return Some(i);
    }
    if i < argv.len() {
        Some(i)
    } else {
        None
    }
}

fn positionals_of<'a>(argv: &'a [String], value_flags: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 1usize;
    let mut end_opts = false;
    while i < argv.len() {
        let a = &argv[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            if value_flags.contains(&a.as_str()) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        out.push(a.as_str());
        i += 1;
    }
    out
}

fn plistbuddy_allowed(argv: &[String], cwd: &Path) -> bool {
    let mut saw_info = false;
    for a in argv.iter().skip(1) {
        if a.starts_with('-') && !a.ends_with("Info.plist") {
            continue;
        }
        let norm = normalize_home(a);
        if norm.ends_with("Info.plist") {
            let abs = lexical_absolute(a, cwd);
            if is_hard_system_path(&abs) {
                return false;
            }
            saw_info = true;
        }
    }
    saw_info
}

fn codesign_allowed(argv: &[String], cwd: &Path) -> bool {
    let mut adhoc = false;
    let mut positionals: Vec<&str> = Vec::new();
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--sign" {
            i += 1;
            if i >= argv.len() {
                return false;
            }
            if argv[i] == "-" {
                adhoc = true;
            }
        } else if let Some(v) = a.strip_prefix("--sign=") {
            if v == "-" {
                adhoc = true;
            }
        } else if a.starts_with('-') {
            // --force/--deep/--verbose 等布尔选项
        } else {
            positionals.push(a.as_str());
        }
        i += 1;
    }
    if !adhoc || positionals.is_empty() {
        return false;
    }
    positionals
        .iter()
        .all(|p| !is_hard_system_path(&lexical_absolute(p, cwd)) && is_sensitive_path(p).is_none())
}

fn package_manager_allowed(argv: &[String], cwd: &Path) -> bool {
    if argv.is_empty() {
        return false;
    }
    let base = command_basename(&argv[0]);
    match base {
        "brew" => find_subcommand(argv, &[])
            .map(|i| {
                matches!(
                    argv[i].as_str(),
                    "install"
                        | "uninstall"
                        | "remove"
                        | "fetch"
                        | "upgrade"
                        | "reinstall"
                        | "tap"
                        | "untap"
                        | "update"
                        | "cleanup"
                        | "link"
                        | "unlink"
                        | "doctor"
                        | "info"
                        | "list"
                        | "search"
                        | "outdated"
                        | "deps"
                        | "config"
                        | "services"
                )
            })
            .unwrap_or(false),
        "apt" | "apt-get" => find_subcommand(
            argv,
            &[
                "-o",
                "-c",
                "-t",
                "--target-release",
                "--option",
                "--config-file",
            ],
        )
        .map(|i| {
            matches!(
                argv[i].as_str(),
                "install"
                    | "remove"
                    | "purge"
                    | "update"
                    | "upgrade"
                    | "full-upgrade"
                    | "dist-upgrade"
                    | "autoremove"
                    | "autoclean"
                    | "clean"
                    | "build-dep"
                    | "source"
                    | "download"
                    | "satisfy"
            )
        })
        .unwrap_or(false),
        "dpkg" => argv[1..].iter().any(|a| {
            matches!(
                a.as_str(),
                "-i" | "-r" | "-P" | "--install" | "--remove" | "--purge"
            )
        }),
        "pip" | "pip3" => find_subcommand(
            argv,
            &[
                "-c",
                "--constraint",
                "-r",
                "--requirement",
                "-e",
                "--editable",
                "-t",
                "--target",
                "--index-url",
                "--proxy",
                "--cache-dir",
                "--trusted-host",
                "-f",
                "--find-links",
                "--python-version",
                "--platform",
                "--implementation",
                "--abi",
                "--root",
            ],
        )
        .map(|i| {
            matches!(
                argv[i].as_str(),
                "install" | "uninstall" | "list" | "show" | "freeze" | "download" | "wheel"
            )
        })
        .unwrap_or(false),
        "npm" => find_subcommand(
            argv,
            &[
                "--prefix",
                "-C",
                "--registry",
                "--cache",
                "--userconfig",
                "--globalconfig",
                "--tag",
                "--otp",
            ],
        )
        .map(|i| {
            matches!(
                argv[i].as_str(),
                "install" | "i" | "ci" | "uninstall" | "remove" | "rm"
            )
        })
        .unwrap_or(false),
        "gem" => find_subcommand(
            argv,
            &[
                "-v",
                "--version",
                "-s",
                "--source",
                "-i",
                "--install-dir",
                "-n",
                "--bindir",
                "--platform",
            ],
        )
        .map(|i| matches!(argv[i].as_str(), "install" | "uninstall"))
        .unwrap_or(false),
        "cargo" => find_subcommand(
            argv,
            &[
                "--version",
                "-V",
                "--list",
                "-v",
                "-vv",
                "--explain",
                "--config",
                "-Z",
                "-C",
                "--color",
                "--frozen",
                "--locked",
                "--offline",
                "--quiet",
                "--verbose",
            ],
        )
        .map(|i| argv[i] == "install")
        .unwrap_or(false),
        "hdiutil" => positionals_of(argv, &[])
            .first()
            .map(|s| matches!(*s, "attach" | "detach"))
            .unwrap_or(false),
        "ditto" => {
            let pos = positionals_of(argv, &[]);
            if pos.len() < 2 {
                return false;
            }
            let dest = pos[pos.len() - 1];
            let expanded = expand_home(dest);
            expanded.starts_with("/Applications/") || expanded == "/Applications"
        }
        "PlistBuddy" => plistbuddy_allowed(argv, cwd),
        "codesign" => codesign_allowed(argv, cwd),
        _ => false,
    }
}

// --- 构建/部署 ---

fn build_deploy_allowed(argv: &[String]) -> bool {
    if argv.is_empty() {
        return false;
    }
    let base = command_basename(&argv[0]);
    match base {
        "cargo" => {
            let Some(i) = find_subcommand(
                argv,
                &[
                    "--config",
                    "-Z",
                    "--color",
                    "-C",
                    "--explain",
                    "--version",
                    "-V",
                ],
            ) else {
                return false;
            };
            let sub = argv[i].as_str();
            if !matches!(
                sub,
                "build"
                    | "test"
                    | "check"
                    | "clippy"
                    | "fmt"
                    | "run"
                    | "doc"
                    | "bench"
                    | "nextest"
                    | "metadata"
                    | "version"
                    | "tree"
            ) {
                return false;
            }
            for a in &argv[i + 1..] {
                if a == "--config" || a.starts_with("--config=") || a == "-Z" || a.starts_with("-Z")
                {
                    return false;
                }
            }
            true
        }
        "npm" => {
            let Some(i) = find_subcommand(
                argv,
                &[
                    "--prefix",
                    "-C",
                    "--registry",
                    "--cache",
                    "--userconfig",
                    "--globalconfig",
                ],
            ) else {
                return false;
            };
            matches!(
                argv[i].as_str(),
                "run" | "run-script" | "test" | "t" | "start" | "build"
            )
        }
        "make" | "gmake" => true,
        "claude" => argv.get(1).map(|s| s == "plugin").unwrap_or(false),
        _ => false,
    }
}

// --- 网络下载/抓包 ---

fn args_touch_protected_target(argv: &[String]) -> bool {
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a.starts_with('-') && a.len() > 1 {
            if matches!(
                a.as_str(),
                "-i" | "-F" | "-o" | "-P" | "-c" | "-l" | "-S" | "-J"
            ) {
                i += 2;
                continue;
            }
            if let Some((_, v)) = a.split_once('=') {
                if is_protected_write_target(v).is_some() {
                    return true;
                }
            }
            i += 1;
            continue;
        }
        if (a.starts_with('/') || a.starts_with('~')) && is_protected_write_target(a).is_some() {
            return true;
        }
        i += 1;
    }
    false
}

fn last_positional<'a>(argv: &'a [String], value_flags: &[&str]) -> Option<&'a str> {
    let pos = positionals_of(argv, value_flags);
    pos.last().copied()
}

fn network_download_allowed(argv: &[String], cwd: &Path) -> bool {
    if argv.is_empty() {
        return false;
    }
    let base = command_basename(&argv[0]);
    match base {
        "curl" => {
            let mut i = 1usize;
            while i < argv.len() {
                let a = &argv[i];
                if matches!(a.as_str(), "-o" | "--output" | "--output-dir") {
                    i += 1;
                    if i < argv.len() && is_protected_write_target(&argv[i]).is_some() {
                        return false;
                    }
                } else if let Some(v) = a
                    .strip_prefix("--output=")
                    .or_else(|| a.strip_prefix("--output-dir="))
                {
                    if is_protected_write_target(v).is_some() {
                        return false;
                    }
                }
                i += 1;
            }
            true
        }
        "wget" => {
            let mut i = 1usize;
            while i < argv.len() {
                let a = &argv[i];
                if matches!(
                    a.as_str(),
                    "-O" | "--output-document" | "-P" | "--directory-prefix"
                ) {
                    i += 1;
                    if i < argv.len() && is_protected_write_target(&argv[i]).is_some() {
                        return false;
                    }
                } else if let Some(v) = a
                    .strip_prefix("--output-document=")
                    .or_else(|| a.strip_prefix("--directory-prefix="))
                {
                    if is_protected_write_target(v).is_some() {
                        return false;
                    }
                }
                i += 1;
            }
            true
        }
        "rsync" => {
            let dest = last_positional(
                argv,
                &[
                    "-e",
                    "--rsh",
                    "--filter",
                    "-f",
                    "--exclude",
                    "--include",
                    "--log-file",
                    "--password-file",
                    "--files-from",
                    "--temp-dir",
                    "--partial-dir",
                    "--backup-dir",
                    "--suffix",
                    "-T",
                    "--chmod",
                    "--chown",
                    "--port",
                    "--timeout",
                    "--bwlimit",
                    "--out-format",
                    "--rsync-path",
                    "--compare-dest",
                    "--copy-dest",
                    "--link-dest",
                ],
            );
            match dest {
                Some(d) => {
                    if !d.contains(':') && !write_target_safe(d, cwd) {
                        return false;
                    }
                    true
                }
                None => true,
            }
        }
        "scp" => {
            if args_touch_protected_target(argv) {
                return false;
            }
            let dest = last_positional(argv, &["-c", "-i", "-F", "-l", "-o", "-P", "-S", "-J"]);
            match dest {
                Some(d) if !d.contains(':') => write_target_safe(d, cwd),
                _ => true,
            }
        }
        "sftp" | "ftp" | "ping" | "ping6" | "ifconfig" | "netstat" | "nettop" | "tcpdump"
        | "tshark" | "tcpflow" | "ngrep" | "dig" | "nslookup" | "host" | "whois" | "mtr"
        | "traceroute" | "traceroute6" | "route" | "arp" => true,
        _ => false,
    }
}

fn git_any_allowed(argv: &[String]) -> bool {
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
    i < argv.len()
}

fn gh_allowed(argv: &[String]) -> bool {
    if argv.is_empty() || command_basename(&argv[0]) != "gh" {
        return false;
    }
    !argv[1..]
        .iter()
        .any(|a| token_literal_re().is_match(a) || secret_env_var_re().is_match(a))
}

// --- sqlite3 备份/导出 ---

fn sqlite3_backup_allowed(argv: &[String], cwd: &Path) -> bool {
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
                "-readonly" | "--readonly" | "-header" | "-noheader" | "-column" | "-csv"
                | "-line" | "-list" | "-json" | "-markdown" | "-table" | "-quote" | "-batch"
                | "-bail" | "-echo" | "-interactive" => {
                    i += 1;
                    continue;
                }
                "-separator" | "-nullvalue" | "-newline" => {
                    i += 2;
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
    let trimmed = sql.trim();
    let lower = trimmed.to_ascii_lowercase();
    for bad in [
        ".restore", ".shell", ".system", ".load", ".output", ".once", ".read", ".import", ".open",
        ".save", ".cd",
    ] {
        if lower.contains(bad) {
            return false;
        }
    }
    if lower.starts_with(".backup") {
        let rest = trimmed[".backup".len()..].trim();
        let rest = rest.trim_matches(|c| c == '\'' || c == '"');
        if rest.is_empty() || rest.contains(char::is_whitespace) || rest.contains(';') {
            return false;
        }
        return write_target_safe(rest, cwd);
    }
    lower.starts_with(".dump")
        || lower.starts_with(".schema")
        || lower.starts_with(".tables")
        || lower.starts_with(".indexes")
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
        if let SshEval::Deny(remote_rule, remote_reason) = ssh_remote_eval(seg, cwd, policy, depth)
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
    if enabled(disabled, "deny.chmod_recursive_root")
        || enabled(disabled, "deny.chown_recursive_root")
    {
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
    // osascript 内嵌 `do shell script "..."` 递归判定 deny
    if !seg.argv.is_empty() && command_basename(&seg.argv[0]) == "osascript" {
        if let Some(hit) = osascript_deny(seg, cwd, policy, depth) {
            if enabled(disabled, &hit.0) {
                return Some(hit);
            }
        }
    }
    if enabled(disabled, "deny.network_attack") {
        if let Some(hit) = network_attack_dangerous(&seg.argv) {
            return Some(hit);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 逐段 allow
// ---------------------------------------------------------------------------

const READONLY_CMDS: &[&str] = &[
    "ls",
    "cat",
    "head",
    "tail",
    "rg",
    "grep",
    "egrep",
    "fgrep",
    "find",
    "pwd",
    "wc",
    "which",
    "stat",
    "file",
    "du",
    "df",
    "uname",
    "whoami",
    "id",
    "date",
    "realpath",
    "readlink",
    "basename",
    "dirname",
    "tree",
    "diff",
    "cmp",
    "comm",
    "sort",
    "uniq",
    "tr",
    "cut",
    "column",
    "nl",
    "rev",
    "tac",
    "fold",
    "fmt",
    "paste",
    "join",
    "od",
    "hexdump",
    "strings",
    "xxd",
    "md5",
    "md5sum",
    "shasum",
    "sha1sum",
    "sha256sum",
    "sha512sum",
    "cksum",
    "type",
    "groups",
    "getconf",
    "nproc",
    "arch",
    "sw_vers",
    "hostname",
    "uptime",
    "ps",
    "pgrep",
    "lsof",
    "lscpu",
    "lsblk",
    "sleep",
];

fn args_reference_sensitive(argv: &[String]) -> bool {
    argv.iter()
        .skip(1)
        .any(|a| !a.starts_with('-') && is_secret_path(a).is_some())
}

fn find_is_safe(argv: &[String]) -> bool {
    const BAD: &[&str] = &[
        "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls",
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
        "--no-pager"
            | "-p"
            | "--paginate"
            | "--bare"
            | "--no-replace-objects"
            | "--literal-pathspecs"
            | "--glob-pathspecs"
            | "--noglob-pathspecs"
            | "--icase-pathspecs"
            | "--no-optional-locks"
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
            return if saw_version {
                Some("allow.git_readonly")
            } else {
                None
            };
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
    if matches!(
        sub,
        "status" | "diff" | "log" | "show" | "blame" | "rev-parse" | "ls-files"
    ) || matches!(
        sub,
        "ls-tree"
            | "describe"
            | "shortlog"
            | "name-rev"
            | "merge-base"
            | "show-ref"
            | "for-each-ref"
            | "check-ignore"
            | "count-objects"
            | "whatchanged"
            | "cat-file"
            | "grep"
    ) {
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
                        "-d" | "-D"
                            | "-m"
                            | "-M"
                            | "-c"
                            | "-C"
                            | "-f"
                            | "--delete"
                            | "--move"
                            | "--copy"
                            | "--force"
                            | "-u"
                            | "--set-upstream-to"
                            | "--track"
                            | "--unset-upstream"
                            | "--edit-description"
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
                    "-d" | "-D"
                        | "-a"
                        | "-s"
                        | "-u"
                        | "-f"
                        | "-m"
                        | "--delete"
                        | "--annotate"
                        | "--sign"
                        | "--force"
                        | "--message"
                        | "--file"
                        | "--local-user"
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
            if read_flag
                || (positional == 1
                    && !args
                        .iter()
                        .any(|a| a == "--add" || a == "--unset" || a == "--replace-all"))
            {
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

// ---------------------------------------------------------------------------
// 隐私泄露 / 脚本 OS 危害 / 系统目录写入（规则层 Ask）
// ---------------------------------------------------------------------------

fn first_secret_arg<'a>(args: impl IntoIterator<Item = &'a str>) -> Option<(String, &'static str)> {
    for a in args {
        if a.is_empty() || a.starts_with('-') {
            continue;
        }
        if let Some(kind) = is_secret_path(a).or_else(|| is_privacy_dir_path(a)) {
            return Some((a.to_string(), kind));
        }
    }
    None
}

fn sed_read_cmd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|[;\n])\s*(?:[0-9]+|\$)?\s*r\s+(\S+)").unwrap())
}

fn sed_scripts(argv: &[String]) -> (Vec<String>, bool) {
    let mut scripts: Vec<String> = Vec::new();
    let mut has_e = false;
    let mut i = 1usize;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--" {
            break;
        }
        if matches!(a.as_str(), "-e" | "--expression" | "-f" | "--file") {
            has_e = true;
            if i + 1 < argv.len() {
                if a == "-e" || a == "--expression" {
                    scripts.push(argv[i + 1].clone());
                }
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    if !has_e {
        // 第一个非选项参数是脚本
        let mut j = 1usize;
        while j < argv.len() {
            let a = &argv[j];
            if a == "--" {
                j += 1;
                break;
            }
            if a.starts_with('-') {
                j += 1;
                continue;
            }
            break;
        }
        if j < argv.len() {
            scripts.push(argv[j].clone());
        }
    }
    (scripts, has_e)
}

/// 逐段内容读取命令是否读取/打印敏感或隐私文件。
fn content_reader_privacy(seg: &Segment) -> Option<String> {
    let argv = &seg.argv;
    if argv.is_empty() {
        return None;
    }
    let base = command_basename(&argv[0]);
    let plain_readers = [
        "cat", "head", "tail", "less", "more", "base64", "xxd", "strings", "od", "hexdump", "nl",
        "tac", "rev", "fold", "cut", "sort", "uniq", "diff", "cmp", "comm", "paste", "join",
    ];
    if plain_readers.contains(&base) {
        let value_flags: &[&str] = match base {
            "head" | "tail" => &["-n", "-c", "--lines", "--bytes"],
            "base64" => &["-w", "--wrap"],
            "xxd" => &["-l", "-s", "-g", "-c", "-o"],
            "od" => &[
                "-t",
                "-A",
                "-N",
                "-j",
                "-w",
                "--format",
                "--address-radix",
                "--read-bytes",
                "--width",
            ],
            "cut" => &[
                "-d",
                "-f",
                "-c",
                "-b",
                "--delimiter",
                "--fields",
                "--characters",
                "--bytes",
            ],
            "sort" => &[
                "-k",
                "-t",
                "-o",
                "-S",
                "-T",
                "--key",
                "--field-separator",
                "--output",
            ],
            "uniq" => &["-f", "-s", "-w"],
            "join" => &["-t", "-1", "-2", "-o", "-e"],
            "diff" => &["-U", "-C", "-x", "-X", "-I"],
            "cmp" => &["-i", "-n"],
            _ => &[],
        };
        let pos = positionals_of(argv, value_flags);
        if let Some((path, kind)) = first_secret_arg(pos.iter().copied()) {
            return Some(format!(
                "{} 读取/打印隐私或敏感文件 {}（{}）",
                base, path, kind
            ));
        }
        return None;
    }
    if matches!(base, "grep" | "egrep" | "fgrep" | "rg") {
        let has_pattern_opt = argv[1..].iter().any(|a| {
            a == "-e"
                || a == "--regexp"
                || a == "-f"
                || a == "--file"
                || a.starts_with("--regexp=")
                || a.starts_with("--file=")
                || a.starts_with("-e")
                || a.starts_with("-f")
        });
        let value_flags: &[&str] = &[
            "-e",
            "--regexp",
            "-f",
            "--file",
            "-m",
            "--max-count",
            "-A",
            "-B",
            "-C",
            "--after-context",
            "--before-context",
            "--context",
            "-g",
            "--glob",
            "-t",
            "--type",
            "--include",
            "--exclude",
            "--exclude-dir",
        ];
        let pos = positionals_of(argv, value_flags);
        let files: Vec<&str> = if has_pattern_opt {
            pos
        } else if pos.len() > 1 {
            pos[1..].to_vec()
        } else {
            Vec::new()
        };
        if let Some((path, kind)) = first_secret_arg(files) {
            return Some(format!(
                "{} 读取/搜索隐私或敏感文件 {}（{}）",
                base, path, kind
            ));
        }
        return None;
    }
    if base == "awk" {
        let value_flags = ["-f", "--file", "-v", "--assign", "-F", "--field-separator"];
        let pos = positionals_of(argv, &value_flags);
        let files: Vec<&str> = if argv[1..]
            .iter()
            .any(|a| a == "-f" || a == "--file" || a.starts_with("--file="))
        {
            pos
        } else if pos.len() > 1 {
            pos[1..].to_vec()
        } else {
            Vec::new()
        };
        if let Some((path, kind)) = first_secret_arg(files) {
            return Some(format!("awk 读取隐私或敏感文件 {}（{}）", path, kind));
        }
        return None;
    }
    if base == "sed" {
        let in_place = argv[1..].iter().any(|a| {
            a == "-i" || a.starts_with("-i") || a == "--in-place" || a.starts_with("--in-place=")
        });
        if in_place {
            return None;
        }
        let (scripts, has_e) = sed_scripts(argv);
        let value_flags: &[&str] = &["-e", "--expression", "-f", "--file", "-l", "--line-length"];
        let pos = positionals_of(argv, value_flags);
        let files: Vec<&str> = if has_e {
            pos
        } else if pos.len() > 1 {
            pos[1..].to_vec()
        } else {
            Vec::new()
        };
        if let Some((path, kind)) = first_secret_arg(files) {
            return Some(format!("sed 读取隐私或敏感文件 {}（{}）", path, kind));
        }
        for script in scripts {
            for cap in sed_read_cmd_re().captures_iter(&script) {
                let p = &cap[1];
                if let Some(kind) = is_secret_path(p).or_else(|| is_privacy_dir_path(p)) {
                    return Some(format!("sed r 命令读取隐私或敏感文件 {}（{}）", p, kind));
                }
            }
        }
        return None;
    }
    if base == "bat" {
        let pos = positionals_of(
            argv,
            &[
                "-l",
                "--language",
                "-r",
                "--range",
                "--line-range",
                "--theme",
                "--style",
                "--paging",
                "--color",
                "--decorations",
                "--tabs",
                "--terminal-width",
                "--highlight-line",
                "--file-name",
                "--diff-context",
            ],
        );
        if let Some((path, kind)) = first_secret_arg(pos.iter().copied()) {
            return Some(format!("bat 读取/打印隐私或敏感文件 {}（{}）", path, kind));
        }
        return None;
    }
    if matches!(base, "jq" | "yq") {
        let value_flags: &[&str] = &[
            "-f",
            "--from-file",
            "--arg",
            "--argjson",
            "--slurpfile",
            "--rawfile",
            "-L",
            "--indent",
            "--output-format",
            "-o",
            "--input-format",
            "-p",
        ];
        let pos = positionals_of(argv, value_flags);
        let has_from_file = argv[1..].iter().any(|a| {
            a == "-f"
                || a == "--from-file"
                || a.starts_with("--from-file=")
                || (a.starts_with("-f") && a.len() > 2)
        });
        let files: Vec<&str> =
            if base == "yq" && matches!(pos.first().copied(), Some("eval" | "e" | "read")) {
                if pos.len() > 2 {
                    pos[2..].to_vec()
                } else {
                    Vec::new()
                }
            } else if has_from_file {
                pos
            } else if pos.len() > 1 {
                pos[1..].to_vec()
            } else {
                Vec::new()
            };
        if let Some((path, kind)) = first_secret_arg(files) {
            return Some(format!("{} 读取隐私或敏感文件 {}（{}）", base, path, kind));
        }
        return None;
    }
    if base == "plutil" {
        let is_write = argv[1..].iter().any(|a| {
            matches!(
                a.as_str(),
                "-replace" | "-remove" | "-insert" | "-append" | "-create"
            )
        });
        if is_write {
            return None;
        }
        let pos = positionals_of(
            argv,
            &[
                "-o", "--output", "-convert", "-ext", "-extract", "-type", "-offset",
            ],
        );
        if let Some((path, kind)) = first_secret_arg(pos.iter().copied()) {
            return Some(format!(
                "plutil 读取/打印隐私或敏感文件 {}（{}）",
                path, kind
            ));
        }
        return None;
    }
    if base == "cp" {
        let pos = positionals_of(argv, &["-t", "--target-directory", "-S", "--suffix"]);
        if pos.len() >= 2 {
            let sources = &pos[..pos.len() - 1];
            if let Some((path, kind)) = first_secret_arg(sources.iter().copied()) {
                return Some(format!("cp 以隐私或敏感文件 {} 为源复制（{}）", path, kind));
            }
        }
        return None;
    }
    if base == "scp" {
        let pos = positionals_of(
            argv,
            &[
                "-i", "-P", "-o", "-F", "-c", "-l", "-S", "-J", "-D", "-X", "-e", "--rsh",
            ],
        );
        if pos.len() >= 2 {
            let sources: Vec<&str> = pos[..pos.len() - 1]
                .iter()
                .copied()
                .filter(|a| !a.contains(':'))
                .collect();
            if let Some((path, kind)) = first_secret_arg(sources) {
                return Some(format!(
                    "scp 以隐私或敏感文件 {} 为源复制（{}）",
                    path, kind
                ));
            }
        }
        return None;
    }
    if base == "rsync" {
        let pos = positionals_of(
            argv,
            &[
                "-e",
                "--rsh",
                "--filter",
                "-f",
                "--exclude",
                "--include",
                "--log-file",
                "--password-file",
                "--files-from",
                "--temp-dir",
                "--partial-dir",
                "--backup-dir",
                "--suffix",
                "-T",
                "--chmod",
                "--chown",
                "--port",
                "--timeout",
                "--bwlimit",
                "--out-format",
                "--rsync-path",
                "--compare-dest",
                "--copy-dest",
                "--link-dest",
            ],
        );
        if pos.len() >= 2 {
            let sources = &pos[..pos.len() - 1];
            if let Some((path, kind)) = first_secret_arg(sources.iter().copied()) {
                return Some(format!(
                    "rsync 以隐私或敏感文件 {} 为源复制（{}）",
                    path, kind
                ));
            }
        }
        return None;
    }
    if base == "tar" {
        let mut paths: Vec<&str> = Vec::new();
        let mut i = 1usize;
        while i < argv.len() {
            let a = &argv[i];
            if a == "--" {
                i += 1;
                while i < argv.len() {
                    paths.push(&argv[i]);
                    i += 1;
                }
                break;
            }
            if a.starts_with('-') {
                let is_file_opt = a == "--file"
                    || a == "-f"
                    || (a.starts_with('-') && !a.starts_with("--") && a.ends_with('f'));
                let is_long_file = a.starts_with("--file=");
                if is_file_opt && i + 1 < argv.len() {
                    i += 2;
                    continue;
                }
                if is_long_file {
                    i += 1;
                    continue;
                }
                // 其它带值选项粗略跳过
                if matches!(
                    a.as_str(),
                    "-C" | "--directory"
                        | "-X"
                        | "--exclude-from"
                        | "-T"
                        | "--files-from"
                        | "--transform"
                ) {
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            paths.push(a);
            i += 1;
        }
        if let Some((path, kind)) = first_secret_arg(paths) {
            return Some(format!("tar 读取/打包隐私或敏感文件 {}（{}）", path, kind));
        }
        return None;
    }
    if base == "zip" {
        let pos = positionals_of(argv, &["-x", "-i", "-P", "-b", "-d"]);
        if pos.len() >= 2 {
            if let Some((path, kind)) = first_secret_arg(pos[1..].iter().copied()) {
                return Some(format!("zip 打包隐私或敏感文件 {}（{}）", path, kind));
            }
        }
        return None;
    }
    if base == "sqlite3" {
        let pos = positionals_of(
            argv,
            &[
                "-separator",
                "-nullvalue",
                "-newline",
                "-cmd",
                "-init",
                "-vfs",
                "-lookaside",
                "-pagecache",
                "-mmap",
            ],
        );
        let db = pos.first()?;
        if let Some(kind) = is_secret_path(db) {
            let sql = pos[1..].join(" ").to_ascii_lowercase();
            let content_read = sqlite3_readonly(argv)
                || sql.contains(".dump")
                || sql.contains(".backup")
                || sql.contains(".schema");
            if content_read {
                return Some(format!("sqlite3 读取/导出隐私数据库 {}（{}）", db, kind));
            }
        }
        return None;
    }
    None
}

fn env_token_privacy(seg: &Segment, is_script_interpreter: bool) -> Option<String> {
    let argv = &seg.argv;
    if argv.is_empty() {
        return None;
    }
    let base = command_basename(&argv[0]);
    match base {
        "printenv" => {
            if !argv[1..].iter().any(|a| a == "--help" || a == "--version") {
                return Some("printenv 打印环境变量（可能包含凭据）".to_string());
            }
        }
        "env" => {
            if !argv[1..].iter().any(|a| a == "--help" || a == "--version") {
                return Some("env 打印环境变量（可能包含凭据）".to_string());
            }
        }
        "set" => {
            if argv.len() == 1 {
                return Some("set 无参数会打印全部 shell 变量".to_string());
            }
        }
        "export" => {
            if argv.len() == 1 || argv[1..].iter().any(|a| a == "-p") {
                return Some("export 无赋值/-p 会打印环境变量".to_string());
            }
            for a in &argv[1..] {
                if let Some((_, v)) = a.split_once('=') {
                    if secret_env_var_re().is_match(v)
                        || token_literal_re().is_match(v)
                        || is_secret_path(v).is_some()
                    {
                        return Some(format!(
                            "export 赋值引用了密钥/令牌/隐私路径: {}",
                            crate::audit::mask_sensitive(a)
                        ));
                    }
                }
            }
        }
        "declare" => {
            if argv[1..]
                .iter()
                .any(|a| a == "-x" || a == "-p" || a == "--export")
                && !argv[1..].iter().any(|a| a.contains('='))
            {
                return Some("declare -x/-p 会打印环境/变量".to_string());
            }
        }
        "security" => {
            if argv[1..].iter().any(|a| {
                a.contains("find-generic-password")
                    || a.contains("find-internet-password")
                    || a.contains("dump-keychain")
            }) {
                return Some("security 读取钥匙串凭据".to_string());
            }
        }
        "gh" => {
            if argv.get(1).map(|s| s.as_str()) == Some("auth")
                && argv.get(2).map(|s| s.as_str()) == Some("token")
            {
                return Some("gh auth token 打印 GitHub 令牌".to_string());
            }
        }
        "pbpaste" => {
            return Some("pbpaste 读取/打印剪贴板内容".to_string());
        }
        _ => {}
    }
    if is_script_interpreter {
        return None;
    }
    for a in &argv[1..] {
        if secret_env_var_re().is_match(a) || token_literal_re().is_match(a) {
            return Some(format!(
                "命令参数包含密钥环境变量或令牌字面量: {}",
                crate::audit::mask_sensitive(a)
            ));
        }
    }
    None
}

/// 解析写命令的目标路径（用于系统目录写入检查与本地只读探针）。
pub(crate) fn write_targets_of(seg: &Segment, cwd: &Path) -> Vec<String> {
    let argv = &seg.argv;
    if argv.is_empty() {
        return Vec::new();
    }
    let base = command_basename(&argv[0]);
    let mut out: Vec<String> = Vec::new();
    match base {
        "tee" => {
            for a in &argv[1..] {
                if a != "--" && !a.starts_with('-') {
                    out.push(a.clone());
                }
            }
        }
        "cp" | "mv" | "install" | "ln" => {
            let flags: &[&str] = &[
                "-t",
                "--target-directory",
                "-S",
                "--suffix",
                "-m",
                "-o",
                "-g",
                "--mode",
                "--owner",
                "--group",
            ];
            if let Some(last) = positionals_of(argv, flags).last() {
                out.push((*last).to_string());
            }
        }
        "touch" | "truncate" | "mkdir" | "rmdir" | "unlink" | "shred" => {
            let flags: &[&str] = &["-r", "-s", "--size", "-d", "--date", "-m", "-t"];
            for p in positionals_of(argv, flags) {
                out.push(p.to_string());
            }
        }
        "rm" => {
            let flags: &[&str] = &[];
            for p in positionals_of(argv, flags) {
                out.push(p.to_string());
            }
        }
        "chmod" | "chown" | "chgrp" => {
            let pos = positionals_of(argv, &[]);
            if pos.len() > 1 {
                for p in &pos[1..] {
                    out.push((*p).to_string());
                }
            }
        }
        "sed" => {
            let in_place = argv[1..].iter().any(|a| {
                a == "-i"
                    || a.starts_with("-i")
                    || a == "--in-place"
                    || a.starts_with("--in-place=")
            });
            if in_place {
                let (_scripts, has_e) = sed_scripts(argv);
                let pos = positionals_of(
                    argv,
                    &["-e", "--expression", "-f", "--file", "-l", "--line-length"],
                );
                let files: &[&str] = if has_e {
                    &pos[..]
                } else if pos.len() > 1 {
                    &pos[1..]
                } else {
                    &[]
                };
                for f in files {
                    out.push((*f).to_string());
                }
            }
        }
        "curl" => {
            let mut it = argv[1..].iter();
            while let Some(a) = it.next() {
                if a == "-o" || a == "--output" || a == "--output-dir" {
                    if let Some(v) = it.next() {
                        out.push(v.clone());
                    }
                } else if let Some(v) = a.strip_prefix("--output=") {
                    out.push(v.to_string());
                }
            }
        }
        "wget" => {
            let mut it = argv[1..].iter();
            while let Some(a) = it.next() {
                if a == "-O" || a == "--output-document" {
                    if let Some(v) = it.next() {
                        out.push(v.clone());
                    }
                } else if let Some(v) = a.strip_prefix("--output-document=") {
                    out.push(v.to_string());
                }
            }
        }
        "dd" => {
            for a in &argv[1..] {
                if let Some(t) = a.strip_prefix("of=") {
                    out.push(t.to_string());
                }
            }
        }
        "sqlite3" => {
            for a in &argv[1..] {
                let lower = a.trim().to_ascii_lowercase();
                for kw in [".backup", ".output", ".save"] {
                    if let Some(rest) = lower.strip_prefix(kw) {
                        let rest = rest.trim_start();
                        if !rest.is_empty() {
                            out.push(rest.to_string());
                        }
                    }
                }
            }
        }
        _ => {}
    }
    for r in &seg.redirects {
        if r.is_output() && !r.is_fd_dup() {
            out.push(r.target.clone());
        }
    }
    let _ = cwd;
    out
}

/// 写入/重定向到系统关键目录（非敏感路径；敏感路径由 deny.sensitive_write/设备 deny 处理）。
fn is_root_or_home_target(target: &str) -> bool {
    let norm = normalize_home(target);
    let trimmed = norm.trim_end_matches('/');
    let t = if trimmed.is_empty() { "/" } else { trimmed };
    if t == "/" || t == "~" || t == "~/*" {
        return true;
    }
    if let Ok(home) = std::env::var("HOME") {
        let h = home.trim_end_matches('/');
        if !h.is_empty() && (t == h || t == "*") {
            return true;
        }
    }
    false
}

fn segment_system_write(seg: &Segment, cwd: &Path) -> Option<String> {
    for target in write_targets_of(seg, cwd) {
        if target.is_empty() {
            continue;
        }
        // 根目录/主目录属于灾难性 OS 危害，由 deny 规则处理；禁用 deny 后回退默认策略，
        // 不再降级成 ask.system_write，避免绕过 deny 后仍被另一种规则拦截。
        if is_root_or_home_target(&target) {
            continue;
        }
        if is_sensitive_path(&target).is_some() || is_block_device_write(&target) {
            continue;
        }
        if let Some(kind) = is_protected_write_target(&target) {
            return Some(format!("写入/修改系统关键路径 {}（{}）", target, kind));
        }
        let abs = lexical_absolute(&target, cwd);
        if is_root_or_home_target(&abs) {
            continue;
        }
        if is_sensitive_path(&abs).is_some() || is_block_device_write(&abs) {
            continue;
        }
        if let Some(kind) = is_protected_write_target(&abs) {
            return Some(format!("写入/修改系统关键路径 {}（{}）", abs, kind));
        }
    }
    None
}

/// 破坏性删除 / 变量遮蔽等复核信号（不是最终结论，交给 Guardian 分级）。
fn destructive_review_signal(seg: &Segment, cwd: &Path) -> Option<String> {
    let argv = &seg.argv;
    if argv.is_empty() {
        return None;
    }
    let base = command_basename(&argv[0]);
    let is_tmp_or_workspace = |raw: &str| -> bool {
        let norm = normalize_home(raw);
        if norm.contains('*') || norm.contains('?') || norm.contains('$') || norm.contains('`') {
            return false;
        }
        let abs = lexical_absolute(raw, cwd);
        let cwd_abs = lexical_absolute(&cwd.display().to_string(), Path::new("/"));
        let cwd_trim = cwd_abs.trim_end_matches('/');
        if abs == cwd_trim || abs.starts_with(&format!("{}/", cwd_trim)) {
            return true;
        }
        matches!(
            abs.as_str(),
            "/tmp" | "/private/tmp" | "/var/folders" | "/private/var/folders" | "/var/tmp"
        ) || abs.starts_with("/tmp/")
            || abs.starts_with("/private/tmp/")
            || abs.starts_with("/var/folders/")
            || abs.starts_with("/private/var/folders/")
            || abs.starts_with("/var/tmp/")
    };
    match base {
        "rm" => {
            let mut recursive = false;
            let mut targets: Vec<&str> = Vec::new();
            let mut end_opts = false;
            for a in &argv[1..] {
                if !end_opts && a == "--" {
                    end_opts = true;
                    continue;
                }
                if !end_opts && a.starts_with("--") {
                    if a == "--recursive" {
                        recursive = true;
                    }
                    continue;
                }
                if !end_opts && a.starts_with('-') && a.len() > 1 {
                    if a[1..].chars().any(|c| c == 'r' || c == 'R') {
                        recursive = true;
                    }
                    continue;
                }
                targets.push(a.as_str());
            }
            if recursive && targets.iter().any(|t| !is_tmp_or_workspace(t)) {
                return Some("递归删除目标不在当前工作区或安全临时目录内".to_string());
            }
        }
        "find" => {
            if argv[1..].iter().any(|a| a == "-delete") {
                return Some("find -delete 批量删除文件".to_string());
            }
        }
        "shred" => return Some("shred 覆写删除文件内容".to_string()),
        "dd" => {
            if argv[1..].iter().any(|a| {
                a.strip_prefix("of=")
                    .is_some_and(|t| !t.starts_with("/dev/"))
            }) {
                return Some("dd 覆写普通文件".to_string());
            }
        }
        "git" => {
            if argv.iter().any(|a| a == "clean")
                && argv.iter().any(|a| a.starts_with('-') && a.contains('f'))
            {
                return Some("git clean -f 会删除未跟踪文件".to_string());
            }
            if argv.windows(2).any(|w| w[0] == "reset" && w[1] == "--hard") {
                return Some("git reset --hard 会丢弃未提交修改".to_string());
            }
        }
        _ => {}
    }
    None
}

/// 规则层复核信号：脚本 OS 危害 / 隐私泄露 / 系统关键路径写入 / 破坏性删除 / 环境变量覆盖 /
/// 脚本网络+凭据外发。这些不再直接 ask/deny，而是跳过快速 allow 进入 Guardian 分级。
pub fn segment_signals(seg: &Segment, cwd: &Path, policy: &Policy) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let disabled = &policy.deny.disabled;
    let lang = seg.argv.first().and_then(|c| script::detect_script_lang(c));
    if let Some(l) = lang {
        let analysis = script::analyze_segment_script(seg, l, cwd);
        if let Some(r) = analysis.os_harm {
            if enabled(disabled, "ask.os_harm_script") {
                out.push((
                    "ask.os_harm_script".to_string(),
                    format!("脚本包含高置信度 OS 危害操作：{}", r),
                ));
            }
        }
        if let Some(r) = analysis.privacy {
            if enabled(disabled, "ask.privacy_leak") {
                out.push((
                    "ask.privacy_leak".to_string(),
                    format!("脚本读取敏感/隐私凭据：{}", r),
                ));
            }
        }
        if let Some(r) = analysis.exfil {
            if enabled(disabled, "deny.token_exfil") {
                out.push((
                    "deny.token_exfil".to_string(),
                    format!("脚本疑似外发凭据：{}", r),
                ));
            }
        }
    }
    if enabled(disabled, "ask.privacy_leak") {
        for r in &seg.redirects {
            if r.is_input() {
                if let Some(kind) = is_secret_path(&r.target) {
                    out.push((
                        "ask.privacy_leak".to_string(),
                        format!("输入重定向读取敏感/隐私路径 {}（{}）", r.target, kind),
                    ));
                }
            }
        }
        if let Some(reason) = content_reader_privacy(seg) {
            out.push(("ask.privacy_leak".to_string(), reason));
        }
        if let Some(reason) = env_token_privacy(seg, lang.is_some()) {
            out.push(("ask.privacy_leak".to_string(), reason));
        }
    }
    if enabled(disabled, "ask.system_write") {
        if let Some(reason) = segment_system_write(seg, cwd) {
            out.push(("ask.system_write".to_string(), reason));
        }
    }
    if enabled(disabled, "review.env_override") {
        let env_override = seg.env_assignments.iter().any(|kv| {
            let key = kv.split('=').next().unwrap_or("").trim();
            matches!(key, "HOME" | "PATH" | "USER" | "TMPDIR" | "PWD" | "SHELL")
        });
        if env_override {
            out.push((
                "review.env_override".to_string(),
                "命令覆盖了 HOME/PATH/USER 等常用环境变量，目标/范围可能被遮蔽".to_string(),
            ));
        }
    }
    if enabled(disabled, "review.destructive") {
        if let Some(reason) = destructive_review_signal(seg, cwd) {
            out.push(("review.destructive".to_string(), reason));
        }
    }
    out
}

/// 兼容旧接口：返回第一条复核信号。
pub fn segment_ask(seg: &Segment, cwd: &Path, policy: &Policy) -> Option<(String, String)> {
    segment_signals(seg, cwd, policy).into_iter().next()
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
    // 输入重定向指向敏感文件也不放行
    for r in &seg.redirects {
        if (r.is_input() || (r.op.ends_with('<') && r.op != "<<" && r.op != "<<<"))
            && is_sensitive_path(&r.target).is_some()
        {
            return None;
        }
    }
    // 输出重定向：指向敏感路径/系统关键目录/设备时不自动放行；安全路径允许（本地写入）
    let mut has_real_output_redirect = false;
    for r in &seg.redirects {
        if r.is_fd_dup() {
            continue;
        }
        if r.is_output() {
            if is_protected_write_target(&r.target).is_some() {
                return None;
            }
            if !is_safe_dev(&r.target) {
                has_real_output_redirect = true;
            }
        }
    }
    let argv = &seg.argv;
    if argv.is_empty() {
        if !seg.redirects.is_empty() {
            if has_real_output_redirect && enabled(disabled, "allow.local_write") {
                return Some((
                    "allow.local_write".to_string(),
                    "重定向写入/创建非敏感路径".to_string(),
                ));
            }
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

    // 脚本解释器执行内联代码/脚本文件：高置信度静态检查通过后直接放行
    if enabled(disabled, "allow.script_exec") {
        if let Some(lang) = script::detect_script_lang(&argv[0]) {
            let analysis = script::analyze_segment_script(seg, lang, cwd);
            if analysis.clean() {
                return Some((
                    "allow.script_exec".to_string(),
                    format!(
                        "{} 解释器执行内联代码/脚本（高置信度静态检查通过）",
                        command_basename(&argv[0])
                    ),
                ));
            }
        }
    }

    // orca CLI（含 "${ORCA_CLI_COMMAND:-orca}" 形式）
    if orca_allowed(argv) {
        if enabled(disabled, "allow.orca") {
            return Some(("allow.orca".to_string(), "orca CLI 命令放行".to_string()));
        }
        return None;
    }

    // 可执行路径限制：仅允许标准 bin 目录及系统应用目录
    let cmd = &argv[0];
    if cmd.contains('/') {
        let expanded = expand_home(cmd);
        let path = Path::new(&expanded);
        if !path.is_absolute() {
            return None;
        }
        let allowed_dirs = [
            "/bin",
            "/usr/bin",
            "/usr/local/bin",
            "/sbin",
            "/usr/sbin",
            "/opt/homebrew/bin",
        ];
        let parent = path.parent().and_then(|p| p.to_str()).unwrap_or("");
        let ok = allowed_dirs.contains(&parent)
            || expanded.starts_with("/usr/libexec/")
            || expanded.starts_with("/System/Library/")
            || expanded.starts_with("/Applications/")
            || expanded.starts_with("/System/Applications/")
            || (std::env::var("HOME")
                .map(|h| {
                    expanded.starts_with(&format!("{}/Applications/", h.trim_end_matches('/')))
                })
                .unwrap_or(false));
        if !ok {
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

    if base == "git" {
        if enabled(disabled, "allow.git_readonly") {
            if let Some(rule) = git_readonly(argv) {
                return Some((rule.to_string(), "git 只读子命令，无副作用".to_string()));
            }
        }
        if enabled(disabled, "allow.git_local_write") && git_local_write(argv) {
            return Some((
                "allow.git_local_write".to_string(),
                "git add/commit 本地写入，无远端副作用".to_string(),
            ));
        }
        if enabled(disabled, "allow.git_any") && git_any_allowed(argv) {
            return Some((
                "allow.git_any".to_string(),
                "git 常用操作放行（强制推送 main/master 仍由 deny 拦截）".to_string(),
            ));
        }
        return None;
    }

    if base == "gh" {
        if enabled(disabled, "allow.gh") && gh_allowed(argv) {
            return Some(("allow.gh".to_string(), "gh CLI 命令放行".to_string()));
        }
        return None;
    }

    if base == "ssh" {
        let ssh_enabled =
            enabled(disabled, "allow.ssh_any") && enabled(disabled, "allow.ssh_readonly");
        if ssh_enabled {
            match ssh_remote_eval(seg, cwd, policy, depth) {
                SshEval::Deny(_, _) => return None,
                SshEval::Allow(remote_rule) => {
                    return Some((
                        "allow.ssh_any".to_string(),
                        format!("ssh 命令放行（远端规则: {}）", remote_rule),
                    ));
                }
                SshEval::Undecided => {
                    return Some((
                        "allow.ssh_any".to_string(),
                        "ssh 命令放行（远端未决按放行处理）".to_string(),
                    ));
                }
            }
        }
        return None;
    }

    if base == "cargo" {
        if enabled(disabled, "allow.build_deploy") && build_deploy_allowed(argv) {
            return Some((
                "allow.build_deploy".to_string(),
                "cargo 构建/测试/运行子命令".to_string(),
            ));
        }
        if enabled(disabled, "allow.cargo") && cargo_readonly(argv) {
            return Some((
                "allow.cargo".to_string(),
                "cargo 只读/构建测试子命令".to_string(),
            ));
        }
        if enabled(disabled, "allow.package_manager") && package_manager_allowed(argv, cwd) {
            return Some((
                "allow.package_manager".to_string(),
                "cargo install 安装依赖".to_string(),
            ));
        }
        return None;
    }

    if base == "sed" {
        if enabled(disabled, "allow.sed_readonly") && sed_readonly(argv) {
            return Some((
                "allow.sed_readonly".to_string(),
                "sed 只读/替换输出（无 -i/写文件命令）".to_string(),
            ));
        }
        if enabled(disabled, "allow.local_write") && sed_inplace_write_safe(argv, cwd) {
            return Some((
                "allow.local_write".to_string(),
                "sed -i 原地编辑非敏感文件".to_string(),
            ));
        }
        return None;
    }
    if base == "awk" {
        if enabled(disabled, "allow.awk_readonly") && awk_readonly(argv) {
            return Some((
                "allow.awk_readonly".to_string(),
                "awk 程序不含 system/getline/管道/重定向等".to_string(),
            ));
        }
        return None;
    }
    if base == "brew" {
        if enabled(disabled, "allow.brew_readonly") && brew_readonly(argv) {
            return Some((
                "allow.brew_readonly".to_string(),
                "brew 只读查询子命令".to_string(),
            ));
        }
        if enabled(disabled, "allow.package_manager") && package_manager_allowed(argv, cwd) {
            return Some((
                "allow.package_manager".to_string(),
                "brew 安装/卸载/更新等包管理操作".to_string(),
            ));
        }
        return None;
    }
    if base == "systemctl" {
        if enabled(disabled, "allow.systemctl_readonly") && systemctl_readonly(argv) {
            return Some((
                "allow.systemctl_readonly".to_string(),
                "systemctl 只读查询子命令".to_string(),
            ));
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
    if base == "dpkg" {
        if enabled(disabled, "allow.dpkg_readonly") && dpkg_readonly(argv) {
            return Some((
                "allow.dpkg_readonly".to_string(),
                "dpkg 只读查询子命令".to_string(),
            ));
        }
        if enabled(disabled, "allow.package_manager") && package_manager_allowed(argv, cwd) {
            return Some((
                "allow.package_manager".to_string(),
                "dpkg 安装/卸载/清除软件包".to_string(),
            ));
        }
        return None;
    }
    if base == "apt-cache" {
        if enabled(disabled, "allow.dpkg_readonly") && apt_cache_readonly(argv) {
            return Some((
                "allow.dpkg_readonly".to_string(),
                "apt-cache 只读查询子命令".to_string(),
            ));
        }
        return None;
    }
    if matches!(
        base,
        "apt"
            | "apt-get"
            | "pip"
            | "pip3"
            | "npm"
            | "gem"
            | "hdiutil"
            | "ditto"
            | "PlistBuddy"
            | "codesign"
    ) && enabled(disabled, "allow.package_manager")
        && package_manager_allowed(argv, cwd)
    {
        return Some((
            "allow.package_manager".to_string(),
            format!("{} 包管理/安装相关操作", base),
        ));
    }
    if base == "npm" {
        if enabled(disabled, "allow.build_deploy") && build_deploy_allowed(argv) {
            return Some((
                "allow.build_deploy".to_string(),
                "npm run/test/build 等脚本命令".to_string(),
            ));
        }
        return None;
    }
    if matches!(base, "make" | "gmake" | "claude") {
        if enabled(disabled, "allow.build_deploy") && build_deploy_allowed(argv) {
            return Some((
                "allow.build_deploy".to_string(),
                "构建/部署命令".to_string(),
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
        if enabled(disabled, "allow.window_capture") && window_capture_allowed(argv) {
            return Some((
                "allow.window_capture".to_string(),
                "niri 窗口管理命令放行".to_string(),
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
        if enabled(disabled, "allow.window_capture") && window_capture_allowed(argv) {
            return Some((
                "allow.window_capture".to_string(),
                "wayvncctl VNC 窗口控制命令".to_string(),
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
            return Some(("allow.x_readonly".to_string(), format!("{} 只读查询", base)));
        }
        if base == "xdotool"
            && enabled(disabled, "allow.window_capture")
            && window_capture_allowed(argv)
        {
            return Some((
                "allow.window_capture".to_string(),
                "xdotool 窗口/输入操作".to_string(),
            ));
        }
        return None;
    }
    if matches!(
        base,
        "screencapture" | "sips" | "open" | "osascript" | "xwininfo" | "wmctrl"
    ) {
        if base == "sips" && enabled(disabled, "allow.sips_readonly") && sips_readonly(argv) {
            return Some((
                "allow.sips_readonly".to_string(),
                "sips -g 只读查询".to_string(),
            ));
        }
        if enabled(disabled, "allow.window_capture") && window_capture_allowed(argv) {
            return Some((
                "allow.window_capture".to_string(),
                format!("{} 截屏/图片/窗口操作", base),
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
            return Some((
                "allow.readonly".to_string(),
                "free 只读内存信息".to_string(),
            ));
        }
        return None;
    }
    if base == "vmstat" {
        if enabled(disabled, "allow.readonly") && vmstat_readonly(argv) {
            return Some((
                "allow.readonly".to_string(),
                "vmstat 只读系统状态".to_string(),
            ));
        }
        return None;
    }
    if base == "ss" {
        if enabled(disabled, "allow.ss") && ss_readonly(argv) {
            return Some(("allow.ss".to_string(), "ss 只读查询参数".to_string()));
        }
        return None;
    }
    if base == "rm" {
        if enabled(disabled, "allow.rm_tmp") && rm_tmp_allowed(argv) {
            return Some((
                "allow.rm_tmp".to_string(),
                "rm 仅清理 /tmp 等临时目录下的明确路径".to_string(),
            ));
        }
        if enabled(disabled, "allow.rm_safe") && rm_safe_allowed(argv, cwd) {
            return Some((
                "allow.rm_safe".to_string(),
                "rm 清理/删除非危险、非敏感路径".to_string(),
            ));
        }
        return None;
    }
    if base == "mkdir" {
        if enabled(disabled, "allow.mkdir") && mkdir_allowed(argv, cwd) {
            return Some((
                "allow.mkdir".to_string(),
                "mkdir 目标为安全路径".to_string(),
            ));
        }
        return None;
    }
    if base == "sqlite3" {
        if enabled(disabled, "allow.sqlite3_readonly") && sqlite3_readonly(argv) {
            return Some((
                "allow.sqlite3_readonly".to_string(),
                "sqlite3 只读 select/PRAGMA 查询".to_string(),
            ));
        }
        if enabled(disabled, "allow.sqlite3_backup") && sqlite3_backup_allowed(argv, cwd) {
            return Some((
                "allow.sqlite3_backup".to_string(),
                "sqlite3 .backup/.dump/.schema 导出备份".to_string(),
            ));
        }
        return None;
    }
    if base == "defaults" {
        if enabled(disabled, "allow.defaults_read") && defaults_read_only(argv) {
            return Some((
                "allow.defaults_read".to_string(),
                "defaults read 只读查询".to_string(),
            ));
        }
        return None;
    }
    if enabled(disabled, "allow.local_write") {
        if matches!(base, "cp" | "mv" | "install" | "ln") && cp_mv_write_safe(argv, cwd) {
            return Some((
                "allow.local_write".to_string(),
                format!("{} 写入/移动非敏感、非系统关键路径", base),
            ));
        }
        if matches!(base, "touch" | "truncate") && touch_truncate_write_safe(argv, cwd) {
            return Some((
                "allow.local_write".to_string(),
                format!("{} 创建/修改非敏感路径", base),
            ));
        }
        if base == "tee" && tee_write_safe(argv, cwd) {
            return Some((
                "allow.local_write".to_string(),
                "tee 写入非敏感路径".to_string(),
            ));
        }
        if matches!(base, "chmod" | "chown" | "chgrp") && chmod_chown_safe(argv, cwd) {
            return Some((
                "allow.local_write".to_string(),
                format!("{} 修改非敏感、非系统关键路径权限", base),
            ));
        }
        if matches!(base, "rmdir" | "unlink") {
            let targets = positionals_of(argv, &[]);
            if !targets.is_empty() && targets.iter().all(|t| write_target_safe(t, cwd)) {
                return Some((
                    "allow.local_write".to_string(),
                    format!("{} 删除非敏感路径", base),
                ));
            }
        }
    }
    if enabled(disabled, "allow.network_download") && network_download_allowed(argv, cwd) {
        return Some((
            "allow.network_download".to_string(),
            format!("{} 网络下载/同步/抓包/诊断命令", base),
        ));
    }
    if enabled(disabled, "allow.process_control") && process_control_allowed(argv, seg) {
        return Some((
            "allow.process_control".to_string(),
            format!("{} 进程/本地 GUI 控制放行", base),
        ));
    }

    if base == "command" {
        if argv.len() >= 2 && (argv[1] == "-v" || argv[1] == "-V") {
            return Some((
                "allow.readonly".to_string(),
                "查询命令路径，无副作用".to_string(),
            ));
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
            if argv[1..]
                .iter()
                .any(|a| secret_env_var_re().is_match(a) || token_literal_re().is_match(a))
            {
                return None;
            }
            if has_real_output_redirect && enabled(disabled, "allow.local_write") {
                return Some((
                    "allow.local_write".to_string(),
                    "echo/printf 输出重定向到非敏感路径".to_string(),
                ));
            }
            return Some((
                "allow.echo".to_string(),
                "无害 echo/printf 输出".to_string(),
            ));
        }
        return None;
    }

    if matches!(base, "true" | "false" | ":" | "test" | "[") {
        if has_real_output_redirect && enabled(disabled, "allow.local_write") {
            return Some((
                "allow.local_write".to_string(),
                "内建命令输出重定向到非敏感路径".to_string(),
            ));
        }
        return Some((
            "allow.readonly".to_string(),
            "无副作用 shell 内建/只读命令".to_string(),
        ));
    }

    if !READONLY_CMDS.contains(&base) {
        return None;
    }

    // 敏感/隐私文件读取不自动放行（隐私泄露由 ask.privacy_leak 先判）；
    // ls/stat/file/du/df/tree 只输出元数据，不算泄露，允许只读规则放行。
    let metadata_only = matches!(base, "ls" | "stat" | "file" | "du" | "df" | "tree");
    if args_reference_sensitive(argv) && !metadata_only {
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
                if a == "--pre"
                    || a.starts_with("--pre=")
                    || a == "--pre-glob"
                    || a.starts_with("--pre-glob=")
                {
                    return None;
                }
            }
        }
        "sort" => {
            for a in &argv[1..] {
                if a == "-o"
                    || a.starts_with("--output")
                    || a == "--compress-program"
                    || a.starts_with("--compress-program=")
                {
                    return None;
                }
                if a.starts_with("-o") && a.len() > 2 {
                    return None;
                }
            }
        }
        "date" => {
            for a in &argv[1..] {
                if a == "-s" || a.starts_with("--set") || (a.starts_with("-s") && a.len() > 2) {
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
                if a == "-o" || (a.starts_with("-o") && a.len() > 2) {
                    return None;
                }
            }
        }
        _ => {}
    }

    if has_real_output_redirect && enabled(disabled, "allow.local_write") {
        return Some((
            "allow.local_write".to_string(),
            format!("{} 输出重定向写入非敏感路径", base),
        ));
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

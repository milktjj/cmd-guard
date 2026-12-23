//! 非 shell 解释器（python/perl/ruby/node/php/lua）内联代码/脚本文件的高置信度静态筛查。
//!
//! 设计原则：宁可漏报不可误报。注释与字符串字面量中的危险字样（例如改测试/规则文件脚本里的
//! `rm -rf /`、fork bomb、`~/.ssh/id_rsa`、`.env`、`GITHUB_TOKEN`）不算风险；只有真正的
//! OS 毁灭调用（`os.system('rm -rf /')`、`shutil.rmtree('/')` 等）和真正的凭据读取调用
//! （`open('~/.ssh/id_rsa')`、`Path(...).read_text()`、`fs.readFileSync(...)` 等）才报风险。

use super::bash::{
    dd_dangerous, is_block_device_write, is_fork_bomb, is_secret_path, mkfs_dangerous,
    recursive_chmod_chown, rm_dangerous, script_dangerous_path, secret_env_var_re,
    shutdown_dangerous, token_literal_re,
};
use crate::lexer::{command_basename, parse, Segment};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptLang {
    Python,
    Perl,
    Ruby,
    Node,
    Php,
    Lua,
}

#[derive(Debug, Clone, Default)]
pub struct ScriptAnalysis {
    pub os_harm: Option<String>,
    pub privacy: Option<String>,
}

impl ScriptAnalysis {
    pub fn clean(&self) -> bool {
        self.os_harm.is_none() && self.privacy.is_none()
    }
}

/// 按 basename 识别脚本解释器（含版本号后缀、pypy、nodejs 等）。
pub fn detect_script_lang(cmd: &str) -> Option<ScriptLang> {
    let base = command_basename(cmd);
    let suffix_numeric = |rest: &str| {
        !rest.is_empty()
            && rest
                .chars()
                .all(|c| c.is_ascii_digit() || c == '.')
            && !rest.starts_with('.')
            && !rest.ends_with('.')
    };
    if base == "python" || (base.starts_with("python") && suffix_numeric(&base["python".len()..])) {
        return Some(ScriptLang::Python);
    }
    if base == "pypy" || (base.starts_with("pypy") && suffix_numeric(&base["pypy".len()..])) {
        return Some(ScriptLang::Python);
    }
    if base == "perl" || (base.starts_with("perl") && suffix_numeric(&base["perl".len()..])) {
        return Some(ScriptLang::Perl);
    }
    if base == "ruby" || (base.starts_with("ruby") && suffix_numeric(&base["ruby".len()..])) {
        return Some(ScriptLang::Ruby);
    }
    if base == "node" || base == "nodejs" {
        return Some(ScriptLang::Node);
    }
    if base == "php" || (base.starts_with("php") && suffix_numeric(&base["php".len()..])) {
        return Some(ScriptLang::Php);
    }
    if base == "lua" || (base.starts_with("lua") && suffix_numeric(&base["lua".len()..])) {
        return Some(ScriptLang::Lua);
    }
    None
}

fn read_script_file(path: &str, cwd: &Path) -> Option<String> {
    if path.is_empty() || path == "-" || path.starts_with('-') {
        return None;
    }
    let expanded = if path == "~" {
        std::env::var("HOME").ok()?
    } else if let Some(rest) = path.strip_prefix("~/") {
        format!(
            "{}/{}",
            std::env::var("HOME").ok()?.trim_end_matches('/'),
            rest
        )
    } else {
        path.to_string()
    };
    let p: PathBuf = if expanded.starts_with('/') {
        PathBuf::from(expanded)
    } else {
        cwd.join(expanded)
    };
    let meta = std::fs::metadata(&p).ok()?;
    if !meta.is_file() || meta.len() > 512 * 1024 {
        return None;
    }
    std::fs::read_to_string(&p).ok()
}

/// 收集该解释器段实际执行的代码：heredoc 正文 + `-c`/`-e`/`-r` 内联参数 + 脚本文件内容。
pub fn collect_script_sources(seg: &Segment, lang: ScriptLang, cwd: &Path) -> Vec<String> {
    let argv = &seg.argv;
    let mut sources: Vec<String> = seg.heredoc_bodies.clone();
    let mut i = 1usize;
    let mut script_file: Option<String> = None;
    let mut saw_eval_code = false;
    while i < argv.len() {
        let a = &argv[i];
        if a == "--" {
            if i + 1 < argv.len() {
                script_file = Some(argv[i + 1].clone());
            }
            break;
        }
        if a == "-" {
            // 从 stdin 读取脚本（heredoc 正文已收集）
            if script_file.is_none() {
                script_file = Some("-".to_string());
            }
            break;
        }
        if !a.starts_with('-') {
            if script_file.is_none() {
                script_file = Some(a.clone());
            }
            break;
        }
        // 带值选项
        let takes_value_short = match lang {
            ScriptLang::Python => matches!(a.as_str(), "-W" | "-X"),
            ScriptLang::Perl => matches!(a.as_str(), "-I" | "-M" | "-m" | "-F" | "-0"),
            ScriptLang::Ruby => matches!(
                a.as_str(),
                "-I" | "-r" | "-C" | "-E" | "-F" | "-K" | "-W" | "-0" | "-x"
            ),
            ScriptLang::Node => matches!(a.as_str(), "-r" | "--require" | "--loader" | "--import"),
            ScriptLang::Php => matches!(a.as_str(), "-d" | "-c" | "-z"),
            ScriptLang::Lua => matches!(a.as_str(), "-l"),
        };
        // 内联代码选项
        let inline_flag = match lang {
            ScriptLang::Python => a == "-c",
            ScriptLang::Perl => a == "-e" || a == "-E",
            ScriptLang::Ruby => a == "-e",
            ScriptLang::Node => a == "-e" || a == "-p" || a == "--eval" || a == "--print",
            ScriptLang::Php => a == "-r",
            ScriptLang::Lua => a == "-e",
        };
        if inline_flag {
            if i + 1 < argv.len() {
                sources.push(argv[i + 1].clone());
                i += 2;
                saw_eval_code = true;
                continue;
            }
            break;
        }
        // `-cfoo` / `-efoo` 连写形式
        if a.len() > 2 && a.starts_with('-') {
            let short = &a[..2];
            let is_inline_short = match lang {
                ScriptLang::Python => short == "-c",
                ScriptLang::Perl => short == "-e" || short == "-E",
                ScriptLang::Ruby => short == "-e",
                ScriptLang::Node => short == "-e" || short == "-p",
                ScriptLang::Php => short == "-r",
                ScriptLang::Lua => short == "-e",
            };
            if is_inline_short {
                sources.push(a[2..].to_string());
                saw_eval_code = true;
                i += 1;
                continue;
            }
        }
        if takes_value_short {
            i += 2;
            continue;
        }
        // 其它选项（--version/--help/-I/-S/-B/-u/-O/-n/-w/-T/-c 等）跳过
        i += 1;
    }
    if let Some(path) = script_file {
        if path != "-" && !saw_eval_code {
            if let Some(text) = read_script_file(&path, cwd) {
                sources.push(text);
            }
        }
    }
    sources
}

#[derive(Debug, Clone, PartialEq)]
enum Kind {
    Ident(String),
    Str(String),
    ExecStr(String),
    Punct(char),
    Num(String),
    Newline,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: Kind,
}

fn lex_script(lang: ScriptLang, code: &str) -> Vec<Tok> {
    let chars: Vec<char> = code.chars().collect();
    let len = chars.len();
    let mut out = Vec::new();
    let mut i = 0usize;
    let is_hash_comment = matches!(
        lang,
        ScriptLang::Python | ScriptLang::Perl | ScriptLang::Ruby | ScriptLang::Php
    );
    let is_slash_comment = matches!(lang, ScriptLang::Node | ScriptLang::Php | ScriptLang::Lua);
    let is_dash_comment = matches!(lang, ScriptLang::Lua);
    while i < len {
        let c = chars[i];
        if c == '\n' {
            out.push(Tok { kind: Kind::Newline });
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // 注释
        if is_hash_comment && c == '#' {
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if is_slash_comment && c == '/' && i + 1 < len && chars[i + 1] == '/' {
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if is_slash_comment && c == '/' && i + 1 < len && chars[i + 1] == '*' {
            i += 2;
            while i + 1 < len && !(chars[i] == '*' && chars[i + 1] == '/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        if is_dash_comment && c == '-' && i + 1 < len && chars[i + 1] == '-' {
            if i + 3 < len && chars[i + 2] == '[' && chars[i + 3] == '[' {
                i += 4;
                while i + 1 < len && !(chars[i] == ']' && chars[i + 1] == ']') {
                    i += 1;
                }
                i = (i + 2).min(len);
            } else {
                while i < len && chars[i] != '\n' {
                    i += 1;
                }
            }
            continue;
        }
        // 字符串
        if c == '\''
            || c == '"'
            || (c == '`'
                && matches!(lang, ScriptLang::Perl | ScriptLang::Ruby | ScriptLang::Php))
        {
            let quote = c;
            let backtick = quote == '`';
            // Python 三引号
            if matches!(lang, ScriptLang::Python)
                && i + 2 < len
                && chars[i + 1] == quote
                && chars[i + 2] == quote
            {
                i += 3;
                let mut val = String::new();
                while i < len {
                    if chars[i] == '\\' && i + 1 < len {
                        val.push(chars[i + 1]);
                        i += 2;
                        continue;
                    }
                    if i + 2 < len
                        && chars[i] == quote
                        && chars[i + 1] == quote
                        && chars[i + 2] == quote
                    {
                        i += 3;
                        break;
                    }
                    val.push(chars[i]);
                    i += 1;
                }
                out.push(Tok {
                    kind: if backtick {
                        Kind::ExecStr(val)
                    } else {
                        Kind::Str(val)
                    },
                });
                continue;
            }
            i += 1;
            let mut val = String::new();
            while i < len {
                let ch = chars[i];
                if ch == '\\' && i + 1 < len {
                    let n = chars[i + 1];
                    match n {
                        'n' => val.push('\n'),
                        't' => val.push('\t'),
                        'r' => val.push('\r'),
                        other => val.push(other),
                    }
                    i += 2;
                    continue;
                }
                if ch == quote {
                    i += 1;
                    break;
                }
                val.push(ch);
                i += 1;
            }
            out.push(Tok {
                kind: if backtick {
                    Kind::ExecStr(val)
                } else {
                    Kind::Str(val)
                },
            });
            continue;
        }
        // Lua 长字符串 [[...]]
        if matches!(lang, ScriptLang::Lua) && c == '[' && i + 1 < len && chars[i + 1] == '[' {
            i += 2;
            let mut val = String::new();
            while i + 1 < len && !(chars[i] == ']' && chars[i + 1] == ']') {
                val.push(chars[i]);
                i += 1;
            }
            i = (i + 2).min(len);
            out.push(Tok {
                kind: Kind::Str(val),
            });
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = i;
            i += 1;
            while i < len && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            out.push(Tok {
                kind: Kind::Ident(ident),
            });
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len
                && (chars[i].is_ascii_alphanumeric() || chars[i] == '.' || chars[i] == '_')
            {
                i += 1;
            }
            let num: String = chars[start..i].iter().collect();
            out.push(Tok {
                kind: Kind::Num(num),
            });
            continue;
        }
        out.push(Tok {
            kind: Kind::Punct(c),
        });
        i += 1;
    }
    out
}

fn find_matching(toks: &[Tok], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open_idx;
    while i < toks.len() {
        if let Kind::Punct(c) = &toks[i].kind {
            match c {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    if depth == 0 {
                        return None;
                    }
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn split_call_args(toks: &[Tok], open_idx: usize, close_idx: usize) -> Vec<Vec<&Tok>> {
    let mut args: Vec<Vec<&Tok>> = vec![Vec::new()];
    let mut depth = 0usize;
    for tok in &toks[open_idx + 1..close_idx] {
        if tok.kind == Kind::Newline {
            continue;
        }
        if let Kind::Punct(c) = &tok.kind {
            match c {
                '(' | '[' | '{' => {
                    depth += 1;
                    args.last_mut().unwrap().push(tok);
                    continue;
                }
                ')' | ']' | '}' => {
                    depth = depth.saturating_sub(1);
                    args.last_mut().unwrap().push(tok);
                    continue;
                }
                ',' if depth == 0 => {
                    args.push(Vec::new());
                    continue;
                }
                _ => {}
            }
        }
        args.last_mut().unwrap().push(tok);
    }
    if args.len() == 1 && args[0].is_empty() {
        return Vec::new();
    }
    args
}

fn strings_in(toks: &[&Tok]) -> Vec<String> {
    toks.iter()
        .filter_map(|t| match &t.kind {
            Kind::Str(s) | Kind::ExecStr(s) => Some(s.clone()),
            _ => None,
        })
        .collect()
}

fn join_string_literals(toks: &[&Tok]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut joined = String::new();
    for t in toks {
        match &t.kind {
            Kind::Str(s) | Kind::ExecStr(s) => {
                out.push(s.clone());
                joined.push_str(s);
            }
            Kind::Punct('+') => {}
            _ => {}
        }
    }
    if !joined.is_empty() && !out.contains(&joined) {
        out.push(joined);
    }
    out
}

fn is_write_mode(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    if t == ">" || t == ">>" || t == "<>" || t.starts_with('>') {
        return true;
    }
    let first = t.chars().next().unwrap_or(' ');
    matches!(first, 'w' | 'a' | 'x') && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '+')
}

/// shell 命令字符串（如 os.system 的参数）是否属于高置信度 OS 毁灭。
fn shell_string_os_harm(cmd: &str) -> Option<String> {
    if is_fork_bomb(cmd) {
        return Some("脚本内联 shell 命令包含 fork bomb".to_string());
    }
    let parsed = parse(cmd);
    for seg in &parsed.segments {
        if let Some((_, reason)) = rm_dangerous(&seg.argv) {
            return Some(format!("脚本内联 shell 命令删除关键目录: {}", reason));
        }
        if let Some((_, reason)) = dd_dangerous(&seg.argv) {
            return Some(format!("脚本内联 shell 命令写块设备: {}", reason));
        }
        if let Some((_, reason)) = mkfs_dangerous(&seg.argv) {
            return Some(format!("脚本内联 shell 命令格式化磁盘: {}", reason));
        }
        if let Some((_, reason)) = shutdown_dangerous(&seg.argv) {
            return Some(format!("脚本内联 shell 命令关机/重启: {}", reason));
        }
        if let Some((_, reason)) = recursive_chmod_chown(seg) {
            return Some(format!("脚本内联 shell 命令递归改权限: {}", reason));
        }
        for r in &seg.redirects {
            if r.is_output() && is_block_device_write(&r.target) {
                return Some(format!("脚本内联 shell 命令写设备文件: {}", r.target));
            }
        }
    }
    None
}

/// shell 命令字符串是否读取/打印敏感/隐私文件或环境凭据。
fn shell_string_privacy(cmd: &str) -> Option<String> {
    if secret_env_var_re().is_match(cmd) || token_literal_re().is_match(cmd) {
        return Some("脚本内联 shell 命令引用密钥环境变量/令牌字面量".to_string());
    }
    let parsed = parse(cmd);
    for seg in &parsed.segments {
        if seg.argv.is_empty() {
            continue;
        }
        let base = command_basename(&seg.argv[0]);
        if matches!(base, "printenv" | "env" | "set" | "pbpaste") {
            return Some(format!("脚本内联 shell 命令打印环境/剪贴板: {}", base));
        }
        if base == "security"
            && seg.argv[1..].iter().any(|a| {
                a.contains("find-generic-password")
                    || a.contains("find-internet-password")
                    || a.contains("dump-keychain")
            })
        {
            return Some("脚本内联 shell 命令读取钥匙串".to_string());
        }
        if base == "gh"
            && seg.argv.get(1).map(|s| s.as_str()) == Some("auth")
            && seg.argv.get(2).map(|s| s.as_str()) == Some("token")
        {
            return Some("脚本内联 shell 命令读取 gh token".to_string());
        }
        if base == "sqlite3" && seg.argv[1..].iter().any(|a| is_secret_path(a).is_some()) {
            return Some("脚本内联 shell 命令读取隐私数据库".to_string());
        }
        let read_content = matches!(
            base,
            "cat"
                | "head"
                | "tail"
                | "less"
                | "more"
                | "base64"
                | "xxd"
                | "strings"
                | "od"
                | "grep"
                | "rg"
                | "egrep"
                | "fgrep"
                | "awk"
                | "sed"
                | "cp"
                | "scp"
                | "tar"
                | "zip"
                | "rsync"
                | "nl"
                | "tac"
                | "cut"
                | "sort"
                | "diff"
                | "hexdump"
        );
        if read_content {
            if base == "sed"
                && seg.argv[1..]
                    .iter()
                    .any(|a| a == "-i" || a.starts_with("-i") || a == "--in-place")
            {
                continue;
            }
            if seg.argv[1..].iter().any(|a| is_secret_path(a).is_some()) {
                return Some(format!("脚本内联 shell 命令 {} 读取敏感/隐私文件", base));
            }
        }
        for r in &seg.redirects {
            if r.is_input() && is_secret_path(&r.target).is_some() {
                return Some(format!(
                    "脚本内联 shell 命令读取敏感/隐私文件输入重定向: {}",
                    r.target
                ));
            }
        }
    }
    None
}

struct Analyzer {
    os_harm: Option<String>,
    privacy: Option<String>,
}

impl Analyzer {
    fn set_os(&mut self, reason: String) {
        if self.os_harm.is_none() {
            self.os_harm = Some(reason);
        }
    }
    fn set_privacy(&mut self, reason: String) {
        if self.privacy.is_none() {
            self.privacy = Some(reason);
        }
    }
}

fn find_matching_tok_slice(toks: &[&Tok], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (i, tok) in toks.iter().enumerate().skip(open_idx) {
        if let Kind::Punct(c) = &tok.kind {
            match c {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => {
                    if depth == 0 {
                        return None;
                    }
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn analyze_tokens(lang: ScriptLang, toks: &[Tok]) -> ScriptAnalysis {
    let mut an = Analyzer {
        os_harm: None,
        privacy: None,
    };
    // 剥离注释与字符串后的骨架文本（用于识别真正的代码标识符/结构）。
    let mut skeleton = String::new();
    for t in toks {
        match &t.kind {
            Kind::Ident(s) => {
                skeleton.push_str(s);
                skeleton.push(' ');
            }
            Kind::Str(_) | Kind::ExecStr(_) => {
                skeleton.push_str("\"\" ");
            }
            Kind::Punct(c) => {
                skeleton.push(*c);
                skeleton.push(' ');
            }
            Kind::Num(n) => {
                skeleton.push_str(n);
                skeleton.push(' ');
            }
            Kind::Newline => skeleton.push('\n'),
        }
    }
    // 骨架中直接出现的系统毁灭工具名（字符串和注释已剥离）。
    for word in ["mkfs", "wipefs"] {
        if skeleton
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
            .any(|w| w == word || (word == "mkfs" && w.starts_with("mkfs.")))
        {
            an.set_os(format!("脚本代码直接引用磁盘格式化工具 {}", word));
        }
    }

    // 简单变量赋值跟踪：var = Path('xxx') / var = 'xxx'，用于 p.read_text()/open(p) 场景。
    let mut var_paths: Vec<(String, Vec<String>)> = Vec::new();
    for i in 0..toks.len() {
        if let Kind::Ident(name) = &toks[i].kind {
            if i + 1 < toks.len() && toks[i + 1].kind == Kind::Punct('=') {
                // 收集右侧到换行/分号（最多 24 个 token）
                let mut j = i + 2;
                let mut rhs: Vec<&Tok> = Vec::new();
                while j < toks.len() && rhs.len() < 24 {
                    if toks[j].kind == Kind::Newline || toks[j].kind == Kind::Punct(';') {
                        break;
                    }
                    rhs.push(&toks[j]);
                    j += 1;
                }
                let mut vals: Vec<String> = Vec::new();
                // Path('x') 或 expanduser('x') 中的字符串
                let mut k = 0usize;
                while k < rhs.len() {
                    if let Kind::Ident(fname) = &rhs[k].kind {
                        if matches!(
                            fname.as_str(),
                            "Path" | "PurePath" | "expanduser" | "join"
                        ) && k + 1 < rhs.len()
                            && rhs[k + 1].kind == Kind::Punct('(')
                        {
                            if let Some(close) = find_matching_tok_slice(&rhs, k + 1) {
                                vals.extend(join_string_literals(&rhs[k + 2..close]));
                                k = close + 1;
                                continue;
                            }
                        }
                    }
                    k += 1;
                }
                if vals.is_empty() {
                    vals = join_string_literals(&rhs);
                }
                // Path.home() / ".claude" / "settings.json" 之类的 home 链
                if rhs.iter().any(|t| matches!(&t.kind, Kind::Ident(n) if n == "home")) {
                    let lit: Vec<String> = rhs
                        .iter()
                        .filter_map(|t| match &t.kind {
                            Kind::Str(s) if !s.starts_with('~') => {
                                Some(s.trim_start_matches('/').to_string())
                            }
                            _ => None,
                        })
                        .collect();
                    if !lit.is_empty() {
                        let cand = format!("~/{}", lit.join("/"));
                        if !vals.contains(&cand) {
                            vals.push(cand);
                        }
                    }
                }
                if !vals.is_empty() {
                    var_paths.retain(|(n, _)| n != name);
                    var_paths.push((name.clone(), vals));
                }
            }
        }
    }
    let resolve_var = |name: &str| -> Vec<String> {
        var_paths
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };

    let check_path_strings = |an: &mut Analyzer, strings: &[String], context: &str| {
        for s in strings {
            if let Some(kind) = is_secret_path(s) {
                an.set_privacy(format!(
                    "脚本 {} 读取敏感/隐私路径 {:?}（{}）",
                    context, s, kind
                ));
            }
        }
    };

    // 只读调用 / 写文件调用 / rmtree / shell 执行调用
    for idx in 0..toks.len() {
        let name = match &toks[idx].kind {
            Kind::Ident(n) => n.as_str(),
            Kind::ExecStr(cmd) => {
                // Perl/PHP/Ruby 反引号直接执行 shell
                if let Some(r) = shell_string_os_harm(cmd) {
                    an.set_os(r);
                }
                if let Some(r) = shell_string_privacy(cmd) {
                    an.set_privacy(r);
                }
                continue;
            }
            _ => continue,
        };
        if idx + 1 >= toks.len() || toks[idx + 1].kind != Kind::Punct('(') {
            continue;
        }
        let Some(close) = find_matching(toks, idx + 1) else {
            continue;
        };
        let args = split_call_args(toks, idx + 1, close);

        // 1) shutil.rmtree / rmtree
        if name == "rmtree" {
            if let Some(first) = args.first() {
                for s in join_string_literals(first) {
                    if let Some(kind) = script_dangerous_path(&s) {
                        an.set_os(format!("脚本调用 {} 删除{}（{}）", name, kind, s));
                    }
                }
            }
        }

        // 2) shell 执行类调用
        if matches!(
            name,
            "system"
                | "popen"
                | "run"
                | "call"
                | "check_call"
                | "check_output"
                | "Popen"
                | "exec"
                | "execSync"
                | "spawn"
                | "spawnSync"
                | "execFile"
                | "execFileSync"
                | "shell_exec"
                | "passthru"
                | "proc_open"
        ) || (name == "execute"
            && idx >= 2
            && toks[idx - 1].kind == Kind::Punct('.')
            && toks[idx - 2].kind == Kind::Ident("os".to_string()))
        {
            let mut all_strings: Vec<String> = Vec::new();
            for arg in &args {
                all_strings.extend(strings_in(arg));
            }
            let joined = all_strings.join(" ");
            if !joined.is_empty() {
                if let Some(r) = shell_string_os_harm(&joined) {
                    an.set_os(r);
                }
                for s in &all_strings {
                    if let Some(r) = shell_string_os_harm(s) {
                        an.set_os(r);
                    }
                }
                if let Some(r) = shell_string_privacy(&joined) {
                    an.set_privacy(r);
                }
                for s in &all_strings {
                    if let Some(r) = shell_string_privacy(s) {
                        an.set_privacy(r);
                    }
                }
            }
        }

        // 3) Path(...).read_text() / .read_bytes() / .open()
        if matches!(name, "Path" | "PurePath") {
            let mut j = close + 1;
            let mut is_read = false;
            if j < toks.len() && toks[j].kind == Kind::Punct('.') {
                j += 1;
                if j < toks.len() {
                    if let Kind::Ident(m) = &toks[j].kind {
                        if matches!(
                            m.as_str(),
                            "read_text" | "read_bytes" | "readlines" | "open" | "read"
                        ) {
                            is_read = true;
                        }
                    }
                }
            }
            if is_read {
                let mut strings = Vec::new();
                for arg in &args {
                    strings.extend(join_string_literals(arg));
                }
                check_path_strings(&mut an, &strings, "Path(...)");
            }
        }

        // 4) 读取调用 open / fs.readFileSync / file_get_contents / fopen / read_text 等
        let is_read_call = matches!(
            name,
            "open"
                | "readFileSync"
                | "readFile"
                | "file_get_contents"
                | "fopen"
                | "read_text"
                | "read_bytes"
                | "readlines"
                | "read"
                | "slurp"
        );
        if is_read_call {
            let is_write = args
                .iter()
                .skip(1)
                .flat_map(|a| strings_in(a))
                .any(|s| is_write_mode(&s));
            if !is_write {
                let mut strings: Vec<String> = Vec::new();
                // 普通读调用取第一个参数；Perl open 所有参数都可能带路径
                if name == "open" && lang == ScriptLang::Perl {
                    for arg in &args {
                        strings.extend(join_string_literals(arg));
                    }
                } else if let Some(first) = args.first() {
                    strings.extend(join_string_literals(first));
                    for t in first {
                        if let Kind::Ident(v) = &t.kind {
                            strings.extend(resolve_var(v));
                        }
                    }
                }
                // read_text 等方法没有参数时，检查紧邻前的 `obj.read_text` 接收者
                if strings.is_empty() && matches!(name, "read_text" | "read_bytes" | "readlines") {
                    if idx >= 2 && toks[idx - 1].kind == Kind::Punct('.') {
                        if let Kind::Ident(obj) = &toks[idx - 2].kind {
                            strings.extend(resolve_var(obj));
                        }
                    }
                }
                // 直接链式调用：Path.home().joinpath(".ssh/id_rsa").read_text()
                if strings.is_empty() {
                    let mut start = idx;
                    while start > 0
                        && toks[start - 1].kind != Kind::Newline
                        && toks[start - 1].kind != Kind::Punct(';')
                    {
                        start -= 1;
                    }
                    let window: Vec<&Tok> = toks[start..idx].iter().collect();
                    if window
                        .iter()
                        .any(|t| matches!(&t.kind, Kind::Ident(n) if n == "home"))
                    {
                        let lit: Vec<String> = window
                            .iter()
                            .filter_map(|t| match &t.kind {
                                Kind::Str(s) => Some(s.trim_start_matches('/').to_string()),
                                _ => None,
                            })
                            .collect();
                        if !lit.is_empty() {
                            strings.push(format!("~/{}", lit.join("/")));
                        }
                    }
                }
                if !strings.is_empty() {
                    check_path_strings(&mut an, &strings, name);
                }
            }
        }
    }

    ScriptAnalysis {
        os_harm: an.os_harm,
        privacy: an.privacy,
    }
}

/// 分析一段脚本代码（内联 `-c`/`-e` 或 heredoc 正文、脚本文件内容）。
pub fn analyze_script(lang: ScriptLang, code: &str) -> ScriptAnalysis {
    let toks = lex_script(lang, code);
    analyze_tokens(lang, &toks)
}

/// 综合检查一个解释器段的 heredoc 正文 + 内联代码 + 脚本文件。
pub fn analyze_segment_script(seg: &Segment, lang: ScriptLang, cwd: &Path) -> ScriptAnalysis {
    let mut combined = ScriptAnalysis::default();
    for src in collect_script_sources(seg, lang, cwd) {
        let a = analyze_script(lang, &src);
        if combined.os_harm.is_none() {
            combined.os_harm = a.os_harm;
        }
        if combined.privacy.is_none() {
            combined.privacy = a.privacy;
        }
    }
    combined
}

//! shell 命令结构化拆分。
//!
//! 不用整串正则硬切：这里做轻量词法扫描，处理引号、转义、`;` `&&` `||` `|` `&`、
//! 重定向、`$(...)` / 反引号 / 进程替换子命令、`sudo` / `env` / `xargs` 包裹、
//! `sh -c` / `eval` 嵌套脚本，以及环境变量赋值前缀。
//! 目标是「不漏判危险段」而不是完整实现 POSIX shell；解析失败会记录在 errors 中，
//! 由上层走 fail-safe，绝不因此放行。

use serde::{Deserialize, Serialize};
use std::path::Path;

const MAX_DEPTH: usize = 12;
const MAX_INPUT_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Separator {
    Start,
    Semi,
    And,
    Or,
    Pipe,
    Amp,
    Newline,
    Group,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redirect {
    pub op: String,
    pub target: String,
}

impl Redirect {
    /// 是否为复制文件描述符（如 `2>&1`、`>&2`）而非写文件。
    pub fn is_fd_dup(&self) -> bool {
        self.op.ends_with(">&") || self.target.starts_with('&')
    }

    /// 是否写文件（`>`、`>>`、`&>`、`>|`、`<>`）。
    pub fn is_output(&self) -> bool {
        if self.is_fd_dup() {
            return false;
        }
        let op = self.op.trim_start_matches(|c: char| c.is_ascii_digit());
        op == ">" || op == ">>" || op == "&>" || op == "&>>" || op == ">|" || op == "<>"
    }

    pub fn is_input(&self) -> bool {
        let op = self.op.trim_start_matches(|c: char| c.is_ascii_digit());
        op == "<" || op == "<>"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Segment {
    /// 该段的近似原始文本（引号已去掉，词之间单空格）。
    pub raw: String,
    /// 拆分后的参数列表（已去引号、转义），尚未剥离包裹。
    pub raw_argv: Vec<String>,
    /// 剥离 sudo/env/xargs 等包裹后的有效命令参数。
    pub argv: Vec<String>,
    pub redirects: Vec<Redirect>,
    /// 该段之前的分隔符。
    pub sep: Separator,
    /// 是否来自子命令替换 / `sh -c` / `eval` 等嵌套上下文。
    pub nested: bool,
    /// 被剥离的包裹器名称（如 sudo、env、xargs、nohup、timeout）。
    pub wrappers: Vec<String>,
    /// 前缀环境变量赋值（KEY=VALUE）。
    pub env_assignments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ParsedCommand {
    pub raw: String,
    pub segments: Vec<Segment>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
enum Tok {
    Word(String),
    Redir(String),
    Sep(Separator),
}

fn is_word_break(c: char) -> bool {
    matches!(
        c,
        ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>'
    )
}

pub fn parse(input: &str) -> ParsedCommand {
    parse_inner(input, 0)
}

fn parse_inner(input: &str, depth: usize) -> ParsedCommand {
    let mut parsed = ParsedCommand {
        raw: input.to_string(),
        ..Default::default()
    };
    if depth > MAX_DEPTH {
        parsed.errors.push("嵌套层级过深".to_string());
        return parsed;
    }
    if input.len() > MAX_INPUT_BYTES {
        parsed.errors.push("命令过长，拒绝解析".to_string());
        return parsed;
    }

    let mut scanner = Scanner::new(input);
    let (toks, nested_scripts) = scanner.run();
    parsed.errors.extend(scanner.errors);

    let (raw_segments, split_errors) = split_tokens(toks);
    parsed.errors.extend(split_errors);

    let mut segments: Vec<Segment> = Vec::new();
    let mut extra_nested: Vec<String> = nested_scripts;

    for (sep, raw_argv, redirects, raw) in raw_segments {
        let (argv, wrappers, env_assignments) = unwrap_argv(&raw_argv);
        // sh -c / eval 嵌套脚本
        if let Some(script) = extract_shell_script(&argv) {
            extra_nested.push(script);
        }
        segments.push(Segment {
            raw,
            raw_argv,
            argv,
            redirects,
            sep,
            nested: depth > 0,
            wrappers,
            env_assignments,
        });
    }

    // 递归解析所有嵌套脚本/子命令；嵌套段追加在同一列表并标记 nested。
    for script in extra_nested {
        let sub = parse_inner(&script, depth + 1);
        parsed.errors.extend(sub.errors);
        for mut seg in sub.segments {
            seg.nested = true;
            segments.push(seg);
        }
    }

    parsed.segments = segments;
    parsed
}

struct Scanner {
    chars: Vec<char>,
    i: usize,
    errors: Vec<String>,
    nested: Vec<String>,
}

impl Scanner {
    fn new(input: &str) -> Self {
        Scanner {
            chars: input.chars().collect(),
            i: 0,
            errors: Vec::new(),
            nested: Vec::new(),
        }
    }

    fn peek(&self, offset: usize) -> Option<char> {
        self.chars.get(self.i + offset).copied()
    }

    fn run(&mut self) -> (Vec<Tok>, Vec<String>) {
        let mut toks = Vec::new();
        while self.i < self.chars.len() {
            let c = self.chars[self.i];
            match c {
                ' ' | '\t' | '\r' => {
                    self.i += 1;
                }
                '\n' => {
                    self.i += 1;
                    toks.push(Tok::Sep(Separator::Newline));
                }
                '#' => {
                    // 词首注释，直到换行
                    while self.i < self.chars.len() && self.chars[self.i] != '\n' {
                        self.i += 1;
                    }
                }
                ';' => {
                    self.i += 1;
                    if self.peek(0) == Some(';') {
                        self.i += 1;
                    }
                    if self.peek(0) == Some('&') {
                        self.i += 1;
                    }
                    toks.push(Tok::Sep(Separator::Semi));
                }
                '&' => {
                    if self.peek(1) == Some('&') {
                        self.i += 2;
                        toks.push(Tok::Sep(Separator::And));
                    } else if self.peek(1) == Some('>') {
                        // &> / &>>
                        let mut op = String::from("&>");
                        self.i += 2;
                        if self.peek(0) == Some('>') {
                            op.push('>');
                            self.i += 1;
                        }
                        toks.push(Tok::Redir(op));
                    } else {
                        self.i += 1;
                        toks.push(Tok::Sep(Separator::Amp));
                    }
                }
                '|' => {
                    if self.peek(1) == Some('|') {
                        self.i += 2;
                        toks.push(Tok::Sep(Separator::Or));
                    } else if self.peek(1) == Some('&') {
                        self.i += 2;
                        toks.push(Tok::Sep(Separator::Pipe));
                    } else {
                        self.i += 1;
                        toks.push(Tok::Sep(Separator::Pipe));
                    }
                }
                '(' | ')' => {
                    self.i += 1;
                    toks.push(Tok::Sep(Separator::Group));
                }
                '<' | '>' => {
                    if self.peek(1) == Some('(') {
                        // 进程替换 <(cmd) / >(cmd) 作为词处理
                        let mut word = String::new();
                        self.scan_proc_subst(&mut word);
                        toks.push(Tok::Word(word));
                    } else {
                        let op = self.scan_redir_op("");
                        toks.push(Tok::Redir(op));
                    }
                }
                c if c.is_ascii_digit() => {
                    // 可能是 fd 重定向（2>、1>>、2>&1）或普通词
                    let mut j = self.i;
                    while j < self.chars.len() && self.chars[j].is_ascii_digit() {
                        j += 1;
                    }
                    if j < self.chars.len() && (self.chars[j] == '>' || self.chars[j] == '<') {
                        let prefix: String = self.chars[self.i..j].iter().collect();
                        self.i = j;
                        let op = self.scan_redir_op(&prefix);
                        toks.push(Tok::Redir(op));
                    } else {
                        let mut word = String::new();
                        self.scan_word(&mut word);
                        if !word.is_empty() {
                            toks.push(Tok::Word(word));
                        }
                    }
                }
                _ => {
                    let mut word = String::new();
                    self.scan_word(&mut word);
                    if !word.is_empty() {
                        toks.push(Tok::Word(word));
                    }
                }
            }
        }
        (toks, std::mem::take(&mut self.nested))
    }

    fn scan_redir_op(&mut self, prefix: &str) -> String {
        let mut op = String::from(prefix);
        let c = self.chars[self.i];
        op.push(c);
        self.i += 1;
        match c {
            '<' => {
                if self.peek(0) == Some('<') {
                    op.push('<');
                    self.i += 1;
                    if self.peek(0) == Some('<') {
                        op.push('<');
                        self.i += 1;
                    }
                } else if self.peek(0) == Some('>') {
                    op.push('>');
                    self.i += 1;
                } else if self.peek(0) == Some('&') {
                    op.push('&');
                    self.i += 1;
                }
            }
            '>' => {
                if self.peek(0) == Some('>') || self.peek(0) == Some('|') || self.peek(0) == Some('&')
                {
                    op.push(self.chars[self.i]);
                    self.i += 1;
                }
            }
            _ => {}
        }
        op
    }

    fn scan_word(&mut self, out: &mut String) {
        while self.i < self.chars.len() {
            let c = self.chars[self.i];
            if (c == '<' || c == '>') && self.peek(1) == Some('(') {
                self.scan_proc_subst(out);
                continue;
            }
            if is_word_break(c) {
                break;
            }
            match c {
                '\\' => {
                    self.i += 1;
                    if self.i < self.chars.len() {
                        let n = self.chars[self.i];
                        self.i += 1;
                        if n != '\n' {
                            out.push(n);
                        }
                    }
                }
                '\'' => {
                    self.i += 1;
                    if !self.consume_single(out) {
                        self.errors.push("未闭合的单引号".to_string());
                        break;
                    }
                }
                '"' => {
                    self.i += 1;
                    if !self.consume_double(out) {
                        self.errors.push("未闭合的双引号".to_string());
                        break;
                    }
                }
                '`' => {
                    self.consume_backtick(out);
                }
                '$' => {
                    if self.peek(1) == Some('(') {
                        self.consume_dollar_paren(out);
                    } else if self.peek(1) == Some('\'') {
                        self.i += 1;
                        self.consume_ansi_c(out);
                    } else {
                        out.push(c);
                        self.i += 1;
                    }
                }
                _ => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
    }

    fn consume_single(&mut self, out: &mut String) -> bool {
        while self.i < self.chars.len() {
            let c = self.chars[self.i];
            self.i += 1;
            if c == '\'' {
                return true;
            }
            out.push(c);
        }
        false
    }

    fn consume_ansi_c(&mut self, out: &mut String) {
        // $'...' 简化处理：读到未转义单引号，转义字符按字面加入
        let mut closed = false;
        while self.i < self.chars.len() {
            let c = self.chars[self.i];
            self.i += 1;
            if c == '\\' && self.i < self.chars.len() {
                let n = self.chars[self.i];
                self.i += 1;
                match n {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    other => out.push(other),
                }
            } else if c == '\'' {
                closed = true;
                break;
            } else {
                out.push(c);
            }
        }
        if !closed {
            self.errors.push("未闭合的 $'...' 引号".to_string());
        }
    }

    fn consume_double(&mut self, out: &mut String) -> bool {
        while self.i < self.chars.len() {
            let c = self.chars[self.i];
            match c {
                '"' => {
                    self.i += 1;
                    return true;
                }
                '\\' => {
                    self.i += 1;
                    if self.i < self.chars.len() {
                        let n = self.chars[self.i];
                        self.i += 1;
                        match n {
                            '"' | '\\' | '$' | '`' => out.push(n),
                            '\n' => { /* 续行 */ }
                            other => {
                                out.push('\\');
                                out.push(other);
                            }
                        }
                    }
                }
                '$' if self.peek(1) == Some('(') => {
                    self.consume_dollar_paren(out);
                }
                '`' => {
                    self.consume_backtick(out);
                }
                _ => {
                    out.push(c);
                    self.i += 1;
                }
            }
        }
        false
    }

    fn consume_backtick(&mut self, out: &mut String) {
        let start = self.i;
        self.i += 1;
        let inner_start = self.i;
        let mut inner = String::new();
        while self.i < self.chars.len() {
            let c = self.chars[self.i];
            if c == '\\' && self.i + 1 < self.chars.len() {
                let n = self.chars[self.i + 1];
                if n == '`' || n == '\\' || n == '$' {
                    inner.push(n);
                    self.i += 2;
                    continue;
                }
                inner.push(c);
                self.i += 1;
                continue;
            }
            if c == '`' {
                let end = self.i;
                self.i += 1;
                self.nested.push(inner);
                let raw: String = self.chars[start..self.i].iter().collect();
                let _ = end;
                let _ = inner_start;
                out.push_str(&raw);
                return;
            }
            inner.push(c);
            self.i += 1;
        }
        self.errors.push("未闭合的反引号".to_string());
        let raw: String = self.chars[start..self.i].iter().collect();
        out.push_str(&raw);
    }

    fn consume_dollar_paren(&mut self, out: &mut String) {
        let start = self.i; // points at '$'
        // 算术展开 $((...))
        if self.peek(2) == Some('(') {
            self.i += 3;
            let mut depth = 2usize; // (( opened
            while self.i < self.chars.len() {
                let c = self.chars[self.i];
                self.i += 1;
                if c == '(' {
                    depth += 1;
                } else if c == ')' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
            }
            if depth != 0 {
                self.errors.push("未闭合的 $((".to_string());
            }
            let raw: String = self.chars[start..self.i].iter().collect();
            out.push_str(&raw);
            return;
        }
        let inner = self.extract_balanced(start + 1); // index of '('
        match inner {
            Some(raw_inner) => {
                self.nested.push(raw_inner);
                let raw: String = self.chars[start..self.i].iter().collect();
                out.push_str(&raw);
            }
            None => {
                self.errors.push("未闭合的 $(".to_string());
                let raw: String = self.chars[start..self.i].iter().collect();
                out.push_str(&raw);
            }
        }
    }

    fn scan_proc_subst(&mut self, out: &mut String) {
        let start = self.i; // at '<' or '>'
        let inner = self.extract_balanced(self.i + 1);
        match inner {
            Some(raw_inner) => {
                self.nested.push(raw_inner);
                let raw: String = self.chars[start..self.i].iter().collect();
                out.push_str(&raw);
            }
            None => {
                self.errors.push("未闭合的进程替换".to_string());
                let raw: String = self.chars[start..self.i].iter().collect();
                out.push_str(&raw);
            }
        }
    }

    /// 从 `open_idx`（指向 '('）开始找匹配的 ')'，返回括号内文本并移动 self.i 到 ')' 之后。
    fn extract_balanced(&mut self, open_idx: usize) -> Option<String> {
        let mut j = open_idx + 1;
        let mut depth = 1usize;
        let mut in_single = false;
        let mut in_double = false;
        while j < self.chars.len() {
            let c = self.chars[j];
            if in_single {
                if c == '\'' {
                    in_single = false;
                }
                j += 1;
                continue;
            }
            if in_double {
                match c {
                    '"' => in_double = false,
                    '\\' => {
                        j += 1; // skip escaped char
                    }
                    _ => {}
                }
                j += 1;
                continue;
            }
            match c {
                '\\' => {
                    j += 1;
                }
                '\'' => in_single = true,
                '"' => in_double = true,
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        let inner: String = self.chars[open_idx + 1..j].iter().collect();
                        self.i = j + 1;
                        return Some(inner);
                    }
                }
                _ => {}
            }
            j += 1;
        }
        self.i = self.chars.len();
        None
    }
}

/// 把 token 流拆成原始段：(前导分隔符, 参数, 重定向, 近似原始文本)。
fn split_tokens(toks: Vec<Tok>) -> (Vec<(Separator, Vec<String>, Vec<Redirect>, String)>, Vec<String>) {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut redirects: Vec<Redirect> = Vec::new();
    let mut raw_parts: Vec<String> = Vec::new();
    let mut pending_redir: Option<String> = None;
    let mut cur_sep = Separator::Start;

    let flush = |words: &mut Vec<String>,
                 redirects: &mut Vec<Redirect>,
                 raw_parts: &mut Vec<String>,
                 cur_sep: &mut Separator,
                 out: &mut Vec<(Separator, Vec<String>, Vec<Redirect>, String)>| {
        if !words.is_empty() || !redirects.is_empty() {
            let raw = raw_parts.join(" ");
            out.push((
                *cur_sep,
                std::mem::take(words),
                std::mem::take(redirects),
                raw,
            ));
            raw_parts.clear();
        }
        *cur_sep = Separator::Start;
    };

    for tok in toks {
        match tok {
            Tok::Word(w) => {
                if let Some(op) = pending_redir.take() {
                    if op.ends_with(">&") {
                        raw_parts.push(format!("{}{}", op, w));
                    } else {
                        raw_parts.push(format!("{} {}", op, w));
                    }
                    redirects.push(Redirect { op, target: w });
                } else {
                    raw_parts.push(w.clone());
                    words.push(w);
                }
            }
            Tok::Redir(op) => {
                if let Some(prev) = pending_redir.take() {
                    errors.push(format!("重定向 `{}` 缺少目标", prev));
                    redirects.push(Redirect {
                        op: prev,
                        target: String::new(),
                    });
                }
                pending_redir = Some(op);
            }
            Tok::Sep(sep) => {
                if let Some(op) = pending_redir.take() {
                    errors.push(format!("重定向 `{}` 缺少目标", op));
                    redirects.push(Redirect {
                        op,
                        target: String::new(),
                    });
                }
                flush(
                    &mut words,
                    &mut redirects,
                    &mut raw_parts,
                    &mut cur_sep,
                    &mut out,
                );
                let mapped = match sep {
                    Separator::Group => Separator::Group,
                    other => other,
                };
                cur_sep = mapped;
            }
        }
    }
    if let Some(op) = pending_redir.take() {
        errors.push(format!("重定向 `{}` 缺少目标", op));
        redirects.push(Redirect {
            op,
            target: String::new(),
        });
    }
    flush(
        &mut words,
        &mut redirects,
        &mut raw_parts,
        &mut cur_sep,
        &mut out,
    );
    (out, errors)
}

pub fn command_basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

fn is_assignment(word: &str) -> bool {
    let Some(eq) = word.find('=') else {
        return false;
    };
    if eq == 0 {
        return false;
    }
    let name = &word[..eq];
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// 剥离前缀环境变量与包裹器，返回 (有效 argv, 包裹器列表, 环境变量赋值)。
fn unwrap_argv(raw: &[String]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut wrappers = Vec::new();
    let mut envs = Vec::new();
    let mut i = 0usize;

    loop {
        // 前缀赋值
        while i < raw.len() && is_assignment(&raw[i]) {
            envs.push(raw[i].clone());
            i += 1;
        }
        if i >= raw.len() {
            return (Vec::new(), wrappers, envs);
        }
        let base = command_basename(&raw[i]).to_string();
        match base.as_str() {
            "sudo" | "doas" => {
                wrappers.push(base);
                i += 1;
                i = skip_options(raw, i, &["-u", "-g", "-p", "-C", "-D", "-r", "-t", "-T", "-U", "-h"], &["--user", "--group", "--prompt", "--chdir", "--role", "--type", "--host", "--other-user", "--close-from"]);
            }
            "env" => {
                wrappers.push(base);
                i += 1;
                // env 选项与赋值
                while i < raw.len() {
                    let a = &raw[i];
                    if a == "--" {
                        i += 1;
                        break;
                    }
                    if a == "-i" || a == "--ignore-environment" || a == "-0" || a == "--null" || a == "-v" || a == "--debug" {
                        i += 1;
                    } else if a == "-u" || a == "--unset" || a == "-C" || a == "--chdir" /* value */ {
                        i += if i + 1 < raw.len() { 2 } else { 1 };
                    } else if a.starts_with("--unset=") || a.starts_with("--chdir=") {
                        i += 1;
                    } else if a == "-S" || a == "--split-string" {
                        // 简化：吞掉其后的字符串参数，不展开 split
                        i += if i + 1 < raw.len() { 2 } else { 1 };
                    } else if a.starts_with("--split-string=") {
                        i += 1;
                    } else if a.starts_with('-') {
                        i += 1;
                    } else if is_assignment(a) {
                        envs.push(a.clone());
                        i += 1;
                    } else {
                        break;
                    }
                }
                if i >= raw.len() {
                    // 裸 `env`（未指定子命令）：保留为命令本身，而不是空的赋值段
                    return (vec!["env".to_string()], wrappers, envs);
                }
            }
            "xargs" => {
                wrappers.push(base);
                i += 1;
                while i < raw.len() {
                    let a = &raw[i];
                    if a == "--" {
                        i += 1;
                        break;
                    }
                    if a == "-I" || a == "-n" || a == "-P" || a == "-L" || a == "-d" || a == "-E"
                        || a == "-s" || a == "-a" || a == "-e" || a == "--replace" || a == "--max-args"
                        || a == "--max-procs" || a == "--delimiter" || a == "--eof" || a == "--max-chars"
                        || a == "--max-lines" || a == "--arg-file" || a == "--process-slot-var"
                    {
                        i += if i + 1 < raw.len() { 2 } else { 1 };
                    } else if a.starts_with('-') {
                        i += 1;
                    } else {
                        break;
                    }
                }
                if i >= raw.len() {
                    // xargs 默认命令是 echo
                    return (vec!["echo".to_string()], wrappers, envs);
                }
            }
            "nohup" => {
                wrappers.push(base);
                i += 1;
            }
            "time" => {
                wrappers.push(base);
                i += 1;
                while i < raw.len() && raw[i].starts_with('-') && raw[i] != "--" {
                    i += 1;
                }
                if i < raw.len() && raw[i] == "--" {
                    i += 1;
                }
            }
            "exec" => {
                wrappers.push(base);
                i += 1;
                while i < raw.len() {
                    let a = &raw[i];
                    if a == "-a" || a == "--a" {
                        i += if i + 1 < raw.len() { 2 } else { 1 };
                    } else if a.starts_with('-') && a != "--" {
                        i += 1;
                    } else if a == "--" {
                        i += 1;
                        break;
                    } else {
                        break;
                    }
                }
            }
            "nice" => {
                wrappers.push(base);
                i += 1;
                if i < raw.len() && (raw[i] == "-n" || raw[i] == "--adjustment") {
                    i += if i + 1 < raw.len() { 2 } else { 1 };
                } else if i < raw.len() && raw[i].starts_with('-') {
                    i += 1;
                }
                if i < raw.len() && raw[i] == "--" {
                    i += 1;
                }
            }
            "timeout" => {
                wrappers.push(base);
                i += 1;
                // 跳过选项
                while i < raw.len() {
                    let a = &raw[i];
                    if a == "-s" || a == "--signal" || a == "-k" || a == "--kill-after" {
                        i += if i + 1 < raw.len() { 2 } else { 1 };
                    } else if a.starts_with('-') && a != "--" {
                        i += 1;
                    } else if a == "--" {
                        i += 1;
                        break;
                    } else {
                        break;
                    }
                }
                // 跳过时长参数
                if i < raw.len() {
                    i += 1;
                }
            }
            "command" => {
                // command -v foo / -V 是查询，不剥离；其它情况剥离包裹
                if i + 1 < raw.len() && (raw[i + 1] == "-v" || raw[i + 1] == "-V") {
                    break;
                }
                wrappers.push(base);
                i += 1;
                while i < raw.len() && raw[i].starts_with('-') && raw[i] != "--" {
                    i += 1;
                }
                if i < raw.len() && raw[i] == "--" {
                    i += 1;
                }
            }
            "builtin" => {
                wrappers.push(base);
                i += 1;
            }
            _ => break,
        }
    }

    (raw[i..].to_vec(), wrappers, envs)
}

fn skip_options(raw: &[String], mut i: usize, with_value: &[&str], long_with_value: &[&str]) -> usize {
    while i < raw.len() {
        let a = &raw[i];
        if a == "--" {
            return i + 1;
        }
        if with_value.contains(&a.as_str()) {
            i += if i + 1 < raw.len() { 2 } else { 1 };
            continue;
        }
        if let Some((k, _)) = a.split_once('=') {
            if long_with_value.contains(&k) {
                i += 1;
                continue;
            }
        }
        if long_with_value.contains(&a.as_str()) {
            i += if i + 1 < raw.len() { 2 } else { 1 };
            continue;
        }
        if a.starts_with('-') && a != "-" {
            i += 1;
            continue;
        }
        break;
    }
    i
}

/// 从有效 argv 提取 `sh -c '...'` / `bash -lc '...'` / `eval ...` 的嵌套脚本。
fn extract_shell_script(argv: &[String]) -> Option<String> {
    if argv.is_empty() {
        return None;
    }
    let base = command_basename(&argv[0]);
    if base == "eval" {
        if argv.len() >= 2 {
            return Some(argv[1..].join(" "));
        }
        return None;
    }
    const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish", "ash"];
    if !SHELLS.contains(&base) {
        return None;
    }
    let mut idx = 1;
    while idx < argv.len() {
        let a = &argv[idx];
        if a == "--" {
            break;
        }
        if a.starts_with('-') && a != "-" {
            if !a.starts_with("--") && a.len() > 1 && a[1..].contains('c') {
                if idx + 1 < argv.len() {
                    return Some(argv[idx + 1].clone());
                }
                return None;
            }
            // 常见带值选项跳过参数，避免误判
            if a == "-o" || a == "+o" {
                idx += 2;
                continue;
            }
            idx += 1;
            continue;
        }
        break;
    }
    None
}

/// 供规则层使用：判断路径是否看起来是 shell 脚本可执行。
pub fn argv_matches(seg: &Segment, names: &[&str]) -> bool {
    if seg.argv.is_empty() {
        return false;
    }
    let base = command_basename(&seg.argv[0]);
    names.contains(&base)
}

/// 在 cwd 向上查找 .git，读取当前分支名（失败返回 None）。
pub fn current_git_branch(cwd: &Path) -> Option<String> {
    let mut dir = cwd.to_path_buf();
    for _ in 0..32 {
        let dotgit = dir.join(".git");
        if dotgit.is_dir() {
            return read_head_branch(&dotgit.join("HEAD"));
        }
        if dotgit.is_file() {
            if let Ok(content) = std::fs::read_to_string(&dotgit) {
                if let Some(rest) = content.trim().strip_prefix("gitdir:") {
                    let gitdir = rest.trim();
                    let gd = if Path::new(gitdir).is_absolute() {
                        Path::new(gitdir).to_path_buf()
                    } else {
                        dir.join(gitdir)
                    };
                    return read_head_branch(&gd.join("HEAD"));
                }
            }
            return None;
        }
        if !dir.pop() {
            break;
        }
    }
    None
}

fn read_head_branch(head: &Path) -> Option<String> {
    let content = std::fs::read_to_string(head).ok()?;
    let line = content.trim();
    let branch = line.strip_prefix("ref:")?.trim();
    let branch = branch.strip_prefix("refs/heads/").unwrap_or(branch);
    if branch.is_empty() {
        None
    } else {
        Some(branch.to_string())
    }
}

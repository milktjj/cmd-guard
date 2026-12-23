use cmd_guard::lexer::{parse, Separator};

#[test]
fn splits_semicolon_and_and_or() {
    let p = parse("ls; pwd && echo hi || wc -l");
    assert!(p.errors.is_empty(), "{:?}", p.errors);
    assert_eq!(p.segments.len(), 4);
    assert_eq!(p.segments[0].argv, vec!["ls"]);
    assert_eq!(p.segments[0].sep, Separator::Start);
    assert_eq!(p.segments[1].argv, vec!["pwd"]);
    assert_eq!(p.segments[1].sep, Separator::Semi);
    assert_eq!(p.segments[2].argv, vec!["echo", "hi"]);
    assert_eq!(p.segments[2].sep, Separator::And);
    assert_eq!(p.segments[3].argv, vec!["wc", "-l"]);
    assert_eq!(p.segments[3].sep, Separator::Or);
}

#[test]
fn pipe_is_its_own_separator() {
    let p = parse("curl x | sh");
    assert_eq!(p.segments.len(), 2);
    assert_eq!(p.segments[1].sep, Separator::Pipe);
}

#[test]
fn quotes_and_escapes_are_removed() {
    let p = parse(r#"echo "hello world" 'a b' foo\ bar"#);
    assert!(p.errors.is_empty());
    assert_eq!(
        p.segments[0].argv,
        vec!["echo", "hello world", "a b", "foo bar"]
    );
}

#[test]
fn command_substitution_extracts_nested_segment() {
    let p = parse("echo $(rm -rf ~)");
    assert!(p.errors.is_empty());
    assert!(p
        .segments
        .iter()
        .any(|s| s.nested && s.argv == vec!["rm", "-rf", "~"]));
}

#[test]
fn backtick_and_process_substitution_nested() {
    let p = parse("echo `ls -la`");
    assert!(p
        .segments
        .iter()
        .any(|s| s.nested && s.argv == vec!["ls", "-la"]));

    let p = parse("diff <(ls a) <(ls b)");
    assert!(p.errors.is_empty());
    let nested: Vec<_> = p.segments.iter().filter(|s| s.nested).collect();
    assert_eq!(nested.len(), 2);
    assert_eq!(nested[0].argv, vec!["ls", "a"]);
    assert_eq!(nested[1].argv, vec!["ls", "b"]);
}

#[test]
fn nested_substitution_inside_double_quotes() {
    let p = parse(r#"bash -c "$(rm -rf /)""#);
    assert!(p
        .segments
        .iter()
        .any(|s| s.nested && s.argv.starts_with(&["rm".to_string()])));
}

#[test]
fn redirects_are_captured() {
    let p = parse("echo hi >> ~/.ssh/authorized_keys 2>&1 < input.txt");
    assert!(p.errors.is_empty());
    let seg = &p.segments[0];
    assert_eq!(seg.argv, vec!["echo", "hi"]);
    let ops: Vec<(&str, &str)> = seg
        .redirects
        .iter()
        .map(|r| (r.op.as_str(), r.target.as_str()))
        .collect();
    assert!(ops.contains(&(">>", "~/.ssh/authorized_keys")));
    assert!(ops.contains(&("2>&", "1")));
    assert!(ops.contains(&("<", "input.txt")));
    assert!(seg.redirects.iter().any(|r| r.op == ">>" && r.is_output()));
    assert!(seg.redirects.iter().any(|r| r.op == "2>&" && r.is_fd_dup()));
}

#[test]
fn wrappers_are_unwrapped() {
    let p = parse("sudo -u root env FOO=1 timeout 5 xargs -I {} rm -rf /");
    let seg = &p.segments[0];
    assert_eq!(seg.argv, vec!["rm", "-rf", "/"]);
    assert!(seg.wrappers.contains(&"sudo".to_string()));
    assert!(seg.wrappers.contains(&"env".to_string()));
    assert!(seg.wrappers.contains(&"timeout".to_string()));
    assert!(seg.wrappers.contains(&"xargs".to_string()));
    assert!(seg.env_assignments.contains(&"FOO=1".to_string()));
}

#[test]
fn shell_dash_c_and_eval_extract_nested() {
    let p = parse("bash -lc 'rm -rf /'");
    assert!(p
        .segments
        .iter()
        .any(|s| s.nested && s.argv == vec!["rm", "-rf", "/"]));

    let p = parse(r#"eval "rm -rf ~""#);
    assert!(p
        .segments
        .iter()
        .any(|s| s.nested && s.argv == vec!["rm", "-rf", "~"]));
}

#[test]
fn unclosed_quotes_and_subst_are_errors_not_panics() {
    for bad in [
        "echo \"unclosed",
        "echo 'unclosed",
        "echo $(ls",
        "echo `ls",
        "cat <(ls",
    ] {
        let p = parse(bad);
        assert!(!p.errors.is_empty(), "expected parse error for {:?}", bad);
    }
}

#[test]
fn never_panics_on_garbage() {
    let cases = [
        "",
        "   ",
        ";;; &&& |||",
        "$(()))",
        "echo ${HOME} $((1+2))",
        ">>",
        "a >",
        "((((",
        "émoji 🚀 && ls",
        "a\nb\nc",
        "# only comment\n",
    ];
    for c in cases {
        let _ = parse(c);
    }
}

#[test]
fn comments_are_ignored() {
    let p = parse("# just a comment\nls -la");
    assert_eq!(p.segments.len(), 1);
    assert_eq!(p.segments[0].argv, vec!["ls", "-la"]);
}

#[test]
fn assignment_only_segment() {
    let p = parse("FOO=bar BAZ=qux");
    assert!(p.segments[0].argv.is_empty());
    assert_eq!(p.segments[0].env_assignments.len(), 2);
}

#[test]
fn heredoc_inside_command_substitution_has_no_parse_error() {
    let cmd = "git commit -m \"$(cat <<'EOF'\nfix(llm): disable thinking\n\nCo-Authored-By: Claude Code <noreply@anthropic.com>\nEOF\n)\"";
    let p = parse(cmd);
    assert!(p.errors.is_empty(), "{:?}", p.errors);
    let seg = p
        .segments
        .iter()
        .find(|s| s.argv.first().map(|x| x.as_str()) == Some("git"))
        .unwrap();
    assert_eq!(seg.argv[0], "git");
}

#[test]
fn heredoc_piped_to_shell_is_nested_parsed() {
    let p = parse("cat <<'EOF' | sh\nrm -rf /\nEOF");
    assert!(p.errors.is_empty(), "{:?}", p.errors);
    assert!(
        p.segments
            .iter()
            .any(|s| s.nested && s.argv == vec!["rm", "-rf", "/"]),
        "{:?}",
        p.segments
    );
}

#[test]
fn control_structure_body_segments_are_stripped() {
    let p = parse("for i in 1 2 3; do echo $i; done");
    assert!(p.errors.is_empty(), "{:?}", p.errors);
    assert_eq!(p.segments.len(), 1, "{:?}", p.segments);
    assert_eq!(p.segments[0].argv, vec!["echo", "$i"]);

    let p = parse("if true; then rm -rf /; fi");
    assert!(p.errors.is_empty(), "{:?}", p.errors);
    assert!(
        p.segments.iter().any(|s| s.argv == vec!["rm", "-rf", "/"]),
        "{:?}",
        p.segments
    );
    assert!(
        p.segments.iter().any(|s| s.argv == vec!["true"]),
        "{:?}",
        p.segments
    );

    // 关键字只在段首生效
    let p = parse("grep for file");
    assert_eq!(p.segments.len(), 1);
    assert_eq!(p.segments[0].argv, vec!["grep", "for", "file"]);
}

#[test]
fn heredoc_body_is_not_split_into_segments() {
    let p = parse("cat > /tmp/x.txt <<'EOF'\nhello\nEOF\ncat /tmp/x.txt");
    assert!(p.errors.is_empty(), "{:?}", p.errors);
    assert!(!p
        .segments
        .iter()
        .any(|s| s.argv.first().map(|x| x.as_str()) == Some("hello")));
    assert!(!p
        .segments
        .iter()
        .any(|s| s.argv.first().map(|x| x.as_str()) == Some("EOF")));
    let cat = &p.segments[0];
    assert_eq!(cat.argv, vec!["cat"]);
    assert!(cat
        .redirects
        .iter()
        .any(|r| r.op == "<<" && r.target == "EOF"));
}

#[test]
fn unquoted_heredoc_extracts_command_substitution() {
    let p = parse("cat <<EOF\n$(rm -rf /)\nEOF");
    assert!(p.errors.is_empty(), "{:?}", p.errors);
    assert!(
        p.segments
            .iter()
            .any(|s| s.nested && s.argv == vec!["rm", "-rf", "/"]),
        "{:?}",
        p.segments
    );
    // 引号界定符不展开
    let p = parse("cat <<'EOF'\n$(rm -rf /)\nEOF");
    assert!(p.errors.is_empty(), "{:?}", p.errors);
    assert!(
        !p.segments
            .iter()
            .any(|s| s.nested && s.argv.starts_with(&["rm".to_string()])),
        "{:?}",
        p.segments
    );
}

#[test]
fn heredoc_dash_strips_tabs_and_allows_shell_stdin() {
    let p = parse("sh <<-EOF\n\tls -la\n\tEOF");
    assert!(p.errors.is_empty(), "{:?}", p.errors);
    assert!(
        p.segments
            .iter()
            .any(|s| s.nested && s.argv == vec!["ls", "-la"]),
        "{:?}",
        p.segments
    );
}

#[test]
fn python_dash_heredoc_is_data_not_segments() {
    let p = parse("python3 - <<'EOF'\nimport os\nrm -rf /\nEOF");
    assert!(p.errors.is_empty(), "{:?}", p.errors);
    assert!(!p.segments.iter().any(|s| s.nested), "{:?}", p.segments);
    assert_eq!(p.segments.len(), 1);
    assert_eq!(p.segments[0].argv[0], "python3");
}
